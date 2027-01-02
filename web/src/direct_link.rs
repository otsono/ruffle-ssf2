//! A direct link between two browsers whose datagram sockets are on the same
//! proxy: a WebRTC data channel that carries their datagrams, with the proxy
//! only carrying the signaling to set it up.

use async_channel::Sender;
use js_sys::{Array, ArrayBuffer, JSON, Object, Reflect, Uint8Array};
use ruffle_core::backend::direct_link::{Instant, LinkProgress};
use std::net::SocketAddr;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    MessageEvent, RtcConfiguration, RtcDataChannel, RtcDataChannelEvent, RtcDataChannelInit,
    RtcDataChannelState, RtcDataChannelType, RtcIceCandidateInit, RtcIceConnectionState,
    RtcIceServer, RtcPeerConnection, RtcPeerConnectionIceEvent, RtcSdpType,
    RtcSessionDescriptionInit,
};

/// What happens on a direct link, reported with the address of the far socket.
pub enum LinkEvent {
    /// Signaling data to send to the far end through the proxy.
    Signal(String),
    /// The far end opened the channel (on the end that answers).
    Channel(RtcDataChannel),
    /// The channel is open.
    Open,
    /// A datagram arrived over the channel.
    Message(Vec<u8>),
    /// The connection to the far end was lost, recovered, or given up.
    Ice(RtcIceConnectionState),
    /// A deadline of the link passed.
    Deadline(Instant),
    /// The link closed.
    Closed,
}

/// The largest datagram that UDP carries.
const MAX_DATAGRAM: u32 = 65535;

/// Reports what happens on one link.
#[derive(Clone)]
pub struct LinkReporter {
    /// The address of the far socket.
    pub peer: SocketAddr,
    /// Tells this link apart from earlier ones to the same address.
    pub id: u64,
    pub events: Sender<(SocketAddr, u64, LinkEvent)>,
}

impl LinkReporter {
    fn report(&self, event: LinkEvent) {
        let _ = self.events.try_send((self.peer, self.id, event));
    }
}

/// The closures a link has handed to the browser. They must outlive every
/// callback, and are unset before they are dropped.
type Callbacks = Vec<Box<dyn std::any::Any>>;

/// A direct link to another socket of the proxy, or one being set up.
pub struct DirectLink {
    pub progress: LinkProgress,
    connection: RtcPeerConnection,
    channel: Option<RtcDataChannel>,
    /// Signaling data from the far end, for the task that sets up the link.
    signals: Sender<String>,
    reporter: LinkReporter,
    callbacks: Callbacks,
}

impl Drop for DirectLink {
    fn drop(&mut self) {
        if let Some(channel) = &self.channel {
            channel.set_onopen(None);
            channel.set_onmessage(None);
            channel.set_onclose(None);
            channel.close();
        }
        self.connection.set_onicecandidate(None);
        self.connection.set_oniceconnectionstatechange(None);
        self.connection.set_ondatachannel(None);
        self.connection.close();
    }
}

fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &key.into(), value);
}

fn get_string(object: &JsValue, key: &str) -> Option<String> {
    Reflect::get(object, &key.into()).ok()?.as_string()
}

fn stringify(object: &Object) -> Option<String> {
    JSON::stringify(object).ok()?.as_string()
}

/// Reports what happens on `channel`, and returns the callbacks doing it.
fn watch_channel(channel: &RtcDataChannel, reporter: &LinkReporter) -> Callbacks {
    channel.set_binary_type(RtcDataChannelType::Arraybuffer);

    let on_open = {
        let reporter = reporter.clone();
        Closure::<dyn FnMut()>::new(move || {
            reporter.report(LinkEvent::Open);
        })
    };
    channel.set_onopen(Some(on_open.as_ref().unchecked_ref()));

    let on_message = {
        let reporter = reporter.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            // NOTE: A peer can also send text, or more than a datagram holds.
            if let Ok(data) = event.data().dyn_into::<ArrayBuffer>()
                && data.byte_length() <= MAX_DATAGRAM
            {
                reporter.report(LinkEvent::Message(Uint8Array::new(&data).to_vec()));
            }
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    let on_close = {
        let reporter = reporter.clone();
        Closure::<dyn FnMut()>::new(move || {
            reporter.report(LinkEvent::Closed);
        })
    };
    channel.set_onclose(Some(on_close.as_ref().unchecked_ref()));

    vec![Box::new(on_open), Box::new(on_message), Box::new(on_close)]
}

impl DirectLink {
    /// Starts setting up a link to the far socket of `reporter`, which was
    /// asked for with `nonce`. The end that offers creates the channel, the
    /// other answers.
    pub fn start(
        nonce: u64,
        offer: bool,
        ice_servers: &[String],
        reporter: LinkReporter,
    ) -> Option<Self> {
        let configuration = RtcConfiguration::new();
        let servers = Array::new();
        for url in ice_servers {
            let server = RtcIceServer::new();
            server.set_urls(&JsValue::from_str(url));
            servers.push(&server);
        }
        configuration.set_ice_servers(&servers);
        let connection = RtcPeerConnection::new_with_configuration(&configuration)
            .inspect_err(|e| tracing::error!("Failed to create a direct link, reason {:?}", e))
            .ok()?;
        let mut callbacks: Callbacks = vec![];
        let mut channel = None;

        let on_candidate = {
            let reporter = reporter.clone();
            Closure::<dyn FnMut(RtcPeerConnectionIceEvent)>::new(
                move |event: RtcPeerConnectionIceEvent| {
                    let Some(candidate) = event.candidate() else {
                        return;
                    };
                    let signal = Object::new();
                    set(&signal, "candidate", &candidate.candidate().into());
                    if let Some(mid) = candidate.sdp_mid() {
                        set(&signal, "sdpMid", &mid.into());
                    }
                    if let Some(index) = candidate.sdp_m_line_index() {
                        set(&signal, "sdpMLineIndex", &index.into());
                    }
                    if let Some(text) = stringify(&signal) {
                        reporter.report(LinkEvent::Signal(text));
                    }
                },
            )
        };
        connection.set_onicecandidate(Some(on_candidate.as_ref().unchecked_ref()));
        callbacks.push(Box::new(on_candidate));

        let on_ice_state = {
            let reporter = reporter.clone();
            let connection = connection.clone();
            Closure::<dyn FnMut()>::new(move || {
                reporter.report(LinkEvent::Ice(connection.ice_connection_state()));
            })
        };
        connection.set_oniceconnectionstatechange(Some(on_ice_state.as_ref().unchecked_ref()));
        callbacks.push(Box::new(on_ice_state));

        if offer {
            // NOTE: Datagrams are neither ordered nor sent again, so the channel is not either.
            let init = RtcDataChannelInit::new();
            init.set_ordered(false);
            init.set_max_retransmits(0);
            let created = connection.create_data_channel_with_data_channel_dict("datagrams", &init);
            callbacks.extend(watch_channel(&created, &reporter));
            channel = Some(created);
        } else {
            let on_channel = {
                let reporter = reporter.clone();
                Closure::<dyn FnMut(RtcDataChannelEvent)>::new(move |event: RtcDataChannelEvent| {
                    reporter.report(LinkEvent::Channel(event.channel()));
                })
            };
            connection.set_ondatachannel(Some(on_channel.as_ref().unchecked_ref()));
            callbacks.push(Box::new(on_channel));
        }

        let (signals, incoming_signals) = async_channel::unbounded::<String>();
        {
            let connection = connection.clone();
            let reporter = reporter.clone();
            spawn_local(async move {
                let describe = |kind: RtcSdpType, sdp: &str| {
                    let description = RtcSessionDescriptionInit::new(kind);
                    description.set_sdp(sdp);
                    description
                };
                let send_description = |kind: &str, sdp: &str| {
                    let signal = Object::new();
                    set(&signal, "type", &kind.into());
                    set(&signal, "sdp", &sdp.into());
                    if let Some(text) = stringify(&signal) {
                        reporter.report(LinkEvent::Signal(text));
                    }
                };

                let setup = async {
                    if offer {
                        let offer = JsFuture::from(connection.create_offer()).await.ok()?;
                        let sdp = get_string(&offer, "sdp")?;
                        let local = describe(RtcSdpType::Offer, &sdp);
                        JsFuture::from(connection.set_local_description(&local))
                            .await
                            .ok()?;
                        send_description("offer", &sdp);
                    }
                    let mut described = false;
                    // Ends when the link is dropped.
                    while let Ok(text) = incoming_signals.recv().await {
                        let Ok(signal) = JSON::parse(&text) else {
                            continue;
                        };
                        if let Some(sdp) = get_string(&signal, "sdp") {
                            let is_offer = get_string(&signal, "type").as_deref() == Some("offer");
                            // Only the end that answers takes an offer, and
                            // only the first counts: others are copies of it.
                            if is_offer == offer || described {
                                continue;
                            }
                            described = true;
                            let kind = if is_offer {
                                RtcSdpType::Offer
                            } else {
                                RtcSdpType::Answer
                            };
                            let remote = describe(kind, &sdp);
                            JsFuture::from(connection.set_remote_description(&remote))
                                .await
                                .ok()?;
                            if is_offer {
                                let answer =
                                    JsFuture::from(connection.create_answer()).await.ok()?;
                                let sdp = get_string(&answer, "sdp")?;
                                let local = describe(RtcSdpType::Answer, &sdp);
                                JsFuture::from(connection.set_local_description(&local))
                                    .await
                                    .ok()?;
                                send_description("answer", &sdp);
                            }
                        } else if let Some(candidate) = get_string(&signal, "candidate") {
                            let init = RtcIceCandidateInit::new(&candidate);
                            init.set_sdp_mid(get_string(&signal, "sdpMid").as_deref());
                            let index = Reflect::get(&signal, &"sdpMLineIndex".into())
                                .ok()
                                .and_then(|index| index.as_f64());
                            init.set_sdp_m_line_index(index.map(|index| index as u16));
                            let added = connection
                                .add_ice_candidate_with_opt_rtc_ice_candidate_init(Some(&init));
                            // A candidate that cannot be used is no reason to give up.
                            let _ = JsFuture::from(added).await;
                        }
                    }
                    Some(())
                };
                // The link stays until its deadline, so that the far end cannot
                // begin another at once.
                if setup.await.is_none() {
                    tracing::warn!("Failed to set up a direct link to {}", reporter.peer);
                }
            });
        }

        let link = Self {
            progress: LinkProgress::new(nonce, Instant::now()),
            connection,
            channel,
            signals,
            reporter,
            callbacks,
        };
        link.watch_deadline();
        Some(link)
    }

    /// Reports the link's deadline once it has passed.
    fn watch_deadline(&self) {
        let (Some(deadline), Some(window)) = (self.progress.deadline(), web_sys::window()) else {
            return;
        };
        let reporter = self.reporter.clone();
        let callback =
            Closure::once_into_js(move || reporter.report(LinkEvent::Deadline(deadline)));
        let delay = deadline.saturating_duration_since(Instant::now());
        let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(
            callback.unchecked_ref(),
            delay.as_millis() as i32,
        );
    }

    /// Tells this link apart from earlier ones to the same address.
    pub fn id(&self) -> u64 {
        self.reporter.id
    }

    /// Passes on signaling data from the far end.
    pub fn signal(&self, text: String) {
        let _ = self.signals.try_send(text);
    }

    /// Takes the channel the far end opened, on the end that answers.
    pub fn set_channel(&mut self, channel: RtcDataChannel) {
        if self.channel.is_some() {
            return;
        }
        self.callbacks
            .extend(watch_channel(&channel, &self.reporter));
        self.channel = Some(channel);
    }

    pub fn set_open(&mut self) {
        tracing::info!(
            "Datagrams to {} now go over a direct link",
            self.reporter.peer
        );
        self.progress.opened();
    }

    /// Notes how the connection to the far end is doing. Returns `false` if
    /// it was given up.
    pub fn set_ice_state(&mut self, state: RtcIceConnectionState) -> bool {
        match state {
            RtcIceConnectionState::Connected | RtcIceConnectionState::Completed => {
                self.progress.recovered();
            }
            RtcIceConnectionState::Disconnected if self.progress.is_usable() => {
                self.progress.interrupted(Instant::now());
                self.watch_deadline();
            }
            RtcIceConnectionState::Failed | RtcIceConnectionState::Closed => return false,
            _ => {}
        }
        true
    }

    /// Sends a datagram over the link. Returns `false` if it cannot take
    /// one now.
    pub fn send(&self, data: &[u8]) -> bool {
        match &self.channel {
            Some(channel)
                if self.progress.is_usable()
                    && channel.ready_state() == RtcDataChannelState::Open =>
            {
                channel.send_with_u8_array(data).is_ok()
            }
            _ => false,
        }
    }
}
