package {
    import flash.display.BlendMode;
    import flash.display.Shape;
    import flash.display.Sprite;

    // What a child with BlendMode.ALPHA (first row) or BlendMode.ERASE (second
    // row) takes away from when it isn't drawn into a bitmap: the object it is
    // in, but only if that has a blend mode other than normal. The child covers
    // the left half of the object.
    public class Test extends Sprite {
        public function Test() {
            graphics.beginFill(0xC08040);
            graphics.drawRect(0, 0, 150, 20);
            graphics.endFill();

            var modes:Array = [BlendMode.NORMAL, BlendMode.LAYER, BlendMode.MULTIPLY, BlendMode.SCREEN, BlendMode.LIGHTEN, BlendMode.DARKEN, BlendMode.DIFFERENCE, BlendMode.ADD, BlendMode.SUBTRACT, BlendMode.INVERT, BlendMode.ALPHA, BlendMode.ERASE, BlendMode.OVERLAY, BlendMode.HARDLIGHT, BlendMode.SHADER];
            for (var i:int = 0; i < modes.length; i++) {
                add(modes[i], BlendMode.ALPHA, i * 10, 0);
                add(modes[i], BlendMode.ERASE, i * 10, 10);
            }
        }

        private function add(mode:String, childMode:String, x:Number, y:Number):void {
            var child:Shape = rect(0x000000, 0.5, 4);
            child.blendMode = childMode;
            var group:Sprite = new Sprite();
            group.blendMode = mode;
            group.addChild(rect(0x4080C0, 1, 8));
            group.addChild(child);
            group.x = x + 1;
            group.y = y + 1;
            addChild(group);
        }

        private function rect(color:uint, alpha:Number, width:Number):Shape {
            var shape:Shape = new Shape();
            shape.graphics.beginFill(color, alpha);
            shape.graphics.drawRect(0, 0, width, 8);
            shape.graphics.endFill();
            return shape;
        }
    }
}
