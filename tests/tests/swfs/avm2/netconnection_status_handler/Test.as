package {
    import flash.display.Sprite;
    import flash.events.NetStatusEvent;
    import flash.net.NetConnection;

    // What a NetConnection allows in its netStatus events, and what it is
    // while its connection is replaced or closed.
    public class Test extends Sprite {
        private var connection:NetConnection = new NetConnection();

        public function Test() {
            connection.addEventListener(NetStatusEvent.NET_STATUS, onStatus);
            run("connect(null)", null);
            run("null again", null);
            run("http over null", "http://localhost/a");
            run("http over http", "http://localhost/b");
            run("null over http", null);
            trace("close null");
            connection.close();
            state("after");
            run("http", "http://localhost/c");
            trace("close http");
            connection.close();
            state("after");
            trace("done");
        }

        private function run(name:String, url:String):void {
            trace(name);
            connection.connect(url);
            state("after");
        }

        private function state(name:String):void {
            trace("  " + name + ": connected=" + connection.connected + " uri=" + connection.uri);
        }

        private function onStatus(e:NetStatusEvent):void {
            state("event '" + e.info.code + "'");
            try {
                connection.connect(null);
                trace("    connected");
            } catch (error:Error) {
                trace("    connect threw " + error.errorID);
            }
            connection.close();
            state("  after close");
        }
    }
}
