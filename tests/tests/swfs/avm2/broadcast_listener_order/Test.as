package {
    import flash.display.Sprite;
    import flash.events.Event;

    // Which objects get a broadcast event, and in what order, when their
    // listeners are added and removed while the event is dispatched. Each line
    // has the listeners that were called in a frame.
    public class Test extends Sprite {
        private static const NAMES:String = "abcde";

        private var driver:Sprite = new Sprite();
        private var objects:Object = {};
        private var listeners:Object = {};
        private var frame:int = 0;
        private var called:String = "";

        public function Test() {
            driver.addEventListener(Event.ENTER_FRAME, onEnterFrame);
            driver.addEventListener(Event.EXIT_FRAME, onExitFrame);
            for each (var name:String in NAMES.split("")) {
                objects[name] = new Sprite();
                add(name);
            }
        }

        // The listeners of an object are its name in lower and in upper case.
        private function listener(name:String):Function {
            if (!listeners[name]) {
                listeners[name] = function(e:Event):void {
                    called += name;
                };
            }
            return listeners[name];
        }

        private function add(name:String, useCapture:Boolean = false):void {
            objects[name.toLowerCase()].addEventListener(Event.ENTER_FRAME, listener(name), useCapture);
        }

        private function remove(name:String):void {
            objects[name.toLowerCase()].removeEventListener(Event.ENTER_FRAME, listener(name));
        }

        private function onEnterFrame(e:Event):void {
            frame++;
            switch (frame) {
                case 2:
                    trace("remove c");
                    remove("c");
                    break;
                case 4:
                    trace("add c again");
                    add("c");
                    break;
                case 6:
                    trace("remove b and add it again");
                    remove("b");
                    add("b");
                    break;
                case 8:
                    trace("add a second listener to d");
                    add("D");
                    break;
                case 10:
                    trace("remove the first listener of d");
                    remove("d");
                    break;
                case 12:
                    trace("add it again");
                    add("d");
                    break;
                case 14:
                    trace("replace the listener of e");
                    remove("e");
                    add("E");
                    break;
                case 16:
                    trace("replace the listener of a with one for the capture phase");
                    remove("a");
                    add("a", true);
                    break;
                case 18:
                    trace("add one that is not for the capture phase");
                    add("a");
                    break;
                case 20:
                    trace("remove everything");
                    for each (var name:String in ["a", "b", "c", "D", "d", "E"]) {
                        remove(name);
                    }
                    break;
            }
        }

        private function onExitFrame(e:Event):void {
            if (frame > 21) {
                driver.removeEventListener(Event.ENTER_FRAME, onEnterFrame);
                driver.removeEventListener(Event.EXIT_FRAME, onExitFrame);
                trace("done");
            } else if (frame > 0) {
                trace("frame " + frame + ": " + called);
            }
            called = "";
        }
    }
}
