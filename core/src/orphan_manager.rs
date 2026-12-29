//! Special handling for AVM2 orphan objects

use crate::context::UpdateContext;
use crate::display_object::{DisplayObject, DisplayObjectWeak, TDisplayObject};
use gc_arena::{Collect, Mutation};
use std::rc::Rc;

/// The list of 'orphan' objects - these objects have no parent,
/// so we need to manually run their frames in `run_all_phases_avm2` to match
/// Flash's behavior. Clips are added to this list with `add_orphan_movie`.
/// and are removed automatically by `cleanup_dead_orphans`.
///
/// We store `DisplayObjectWeak`, since we don't want to keep these objects
/// alive if they would otherwise be garbage-collected. The movie will
/// stop ticking whenever garbage collection runs if there are no more
/// strong references around (this matches Flash's behavior).
#[derive(Collect)]
#[collect(no_drop)]
pub struct OrphanManager<'gc> {
    orphans: Rc<Vec<DisplayObjectWeak<'gc>>>,

    /// Whether `construct_frame` may have something to do for an orphan.
    may_need_construction: bool,

    /// Whether `run_frame_scripts` may have something to do for an orphan.
    may_have_frame_scripts: bool,

    /// How many calls to `construct_frames` and `run_frame_scripts` are visiting the orphans.
    /// A goto in the code that they run has to visit the orphans that they didn't reach yet.
    active_walks: u32,

    /// Whether an orphan was added, or may have gotten a parent, since the last cleanup.
    needs_cleanup: bool,
}

impl<'gc> OrphanManager<'gc> {
    fn orphans_mut(&mut self) -> &mut Vec<DisplayObjectWeak<'gc>> {
        Rc::make_mut(&mut self.orphans)
    }

    /// Adds a `MovieClip` to the orphan list. In AVM2, movies advance their
    /// frames even when they are not on a display list. Unfortunately,
    /// multiple SWFS rely on this behavior, so we need to match Flash's
    /// behavior. This should not be called manually - `movie_clip` will
    /// call it when necessary.
    pub fn add_orphan_obj(&mut self, dobj: DisplayObject<'gc>) {
        // Until now, this object was not visited as an orphan.
        self.may_need_construction = true;
        self.may_have_frame_scripts = true;
        self.needs_cleanup = true;

        if !dobj.base().in_orphan_list() {
            dobj.base().set_in_orphan_list(true);
            self.orphans_mut().push(dobj.downgrade());
        }
    }

    /// To be called when an orphan, or an object under it, may have something to construct again.
    pub fn mark_may_need_construction(&mut self) {
        self.may_need_construction = true;
    }

    /// To be called when an orphan, or an object under it, may have a frame script to run again.
    pub fn mark_may_have_frame_scripts(&mut self) {
        self.may_have_frame_scripts = true;
    }

    /// To be called when an object without a parent gets one.
    pub fn mark_needs_cleanup(&mut self) {
        self.needs_cleanup = true;
    }

    /// Runs `construct_frame` for every orphan, unless none of them has anything to construct.
    pub fn construct_frames(context: &mut UpdateContext<'gc>) {
        // This is unset first, because the code that runs below may set it again.
        let marked = std::mem::take(&mut context.orphan_manager.may_need_construction);
        if !marked && context.orphan_manager.active_walks == 0 {
            return;
        }

        let mut unfinished = false;
        context.orphan_manager.active_walks += 1;
        Self::each_orphan_obj(context, |orphan, context| {
            orphan.construct_frame(context);
            unfinished |= orphan.may_need_frame_construction();
        });
        context.orphan_manager.active_walks -= 1;
        context.orphan_manager.may_need_construction |= unfinished;
    }

    /// Runs `run_frame_scripts` for every orphan, unless none of them has anything to run.
    pub fn run_frame_scripts(context: &mut UpdateContext<'gc>) {
        // This is unset first, because the code that runs below may set it again.
        let marked = std::mem::take(&mut context.orphan_manager.may_have_frame_scripts);
        if !marked && context.orphan_manager.active_walks == 0 {
            return;
        }

        let mut unfinished = false;
        context.orphan_manager.active_walks += 1;
        Self::each_orphan_obj(context, |orphan, context| {
            orphan.run_frame_scripts(context);
            unfinished |= orphan.may_have_frame_scripts_to_run();
        });
        context.orphan_manager.active_walks -= 1;
        context.orphan_manager.may_have_frame_scripts |= unfinished;
    }

    pub fn each_orphan_obj(
        context: &mut UpdateContext<'gc>,
        mut f: impl FnMut(DisplayObject<'gc>, &mut UpdateContext<'gc>),
    ) {
        // Clone the Rc before iterating over it. Any modifications must go through
        // `Rc::make_mut` in `orphan_objects_mut`, which will leave this `Rc` unmodified.
        // This ensures that any orphan additions/removals done by `f` will not affect
        // the iteration in this method.
        let orphan_objs: Rc<_> = context.orphan_manager.orphans.clone();

        for orphan in orphan_objs.iter() {
            if let Some(dobj) = valid_orphan(*orphan, context.gc()) {
                f(dobj, context);
            }
        }
    }

    /// Like `cleanup_dead_orphans`, but does nothing when the only orphans to remove
    /// are the ones that have been garbage collected, which are never visited anyway.
    ///
    /// Orphans that acquired a parent can't wait: if they lose it again, they have to
    /// go to the end of the list.
    pub fn cleanup_changed_orphans(&mut self, mc: &Mutation<'gc>) {
        if self.needs_cleanup {
            self.cleanup_dead_orphans(mc);
        }
    }

    /// Called at the end of `run_all_phases_avm2` - removes any movies
    /// that have been garbage collected, or are no longer orphans
    /// (they've since acquired a parent).
    pub fn cleanup_dead_orphans(&mut self, mc: &Mutation<'gc>) {
        self.needs_cleanup = false;
        self.orphans_mut().retain(|d| {
            let Some(dobj) = d.upgrade(mc) else {
                return false;
            };

            let keep = if dobj.parent().is_none() {
                // All clips that become orphaned (have their parent removed, or start out with no parent)
                // get added to the orphan list. However, there's a distinction between clips
                // that are removed from a RemoveObject tag, and clips that are removed from ActionScript.
                //
                // Clips removed from a RemoveObject tag only stay on the orphan list until the end
                // of the frame - this lets them run a framescript (with 'this.parent == null')
                // before they're removed. After that, they're removed from the orphan list,
                // and will not be run in any way.
                //
                // Clips removed from ActionScript stay on the orphan list, and will be run
                // indefinitely (if there are no remaining strong references, they will eventually
                // be garbage collected).
                //
                // To detect this, we check 'placed_by_avm2_script'. This flag get set to 'true'
                // for objects constructed from ActionScript, and for objects moved around
                // in the timeline (add/remove child, swap depths) by ActionScript. A
                // RemoveObject tag will only affect objects instantiated by the timeline,
                // which have not been moved in the displaylist by ActionScript. Therefore,
                // any orphan we see that has 'placed_by_avm2_script()' should stay on the orphan
                // list, because it was not removed by a RemoveObject tag.
                dobj.placed_by_avm2_script()
            } else {
                false
            };
            if !keep {
                dobj.base().set_in_orphan_list(false);
            }
            keep
        });
    }
}

impl Default for OrphanManager<'_> {
    fn default() -> Self {
        Self {
            orphans: Rc::new(Vec::new()),
            may_need_construction: false,
            may_have_frame_scripts: false,
            active_walks: 0,
            needs_cleanup: false,
        }
    }
}

/// If the provided `DisplayObjectWeak` should have frames run, returns
/// Some(clip) with an upgraded `MovieClip`.
/// If this returns `None`, the entry should be removed from the orphan list.
fn valid_orphan<'gc>(
    dobj: DisplayObjectWeak<'gc>,
    mc: &Mutation<'gc>,
) -> Option<DisplayObject<'gc>> {
    dobj.upgrade(mc).filter(|dobj| dobj.parent().is_none())
}
