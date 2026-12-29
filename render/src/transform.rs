use crate::matrix::Matrix;
use crate::perspective_projection::PerspectiveProjection;
use swf::{ColorTransform, Twips};

/// Represents the transform for a DisplayObject.
/// This includes both the transformation matrix and the color transform.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Transform {
    pub matrix: Matrix,
    pub tz: f64,
    pub color_transform: ColorTransform,
    pub perspective_projection: Option<PerspectiveProjection>,
}

pub struct TransformStack {
    stack: Vec<Transform>,

    /// Whether translations are rounded as Flash Player rounds them when drawing to a bitmap.
    round_translations: bool,
}

/// The precision of translations in Flash Player when drawing to a bitmap.
const QUARTER_PIXEL: i64 = Twips::TWIPS_PER_PIXEL as i64 / 4;

impl TransformStack {
    pub fn new() -> Self {
        Self {
            stack: vec![Transform::default()],
            round_translations: false,
        }
    }

    /// Creates a stack for drawing to a bitmap at "high" or "best" quality.
    ///
    /// Flash Player rounds the translation of the first transform (the one given to `draw`)
    /// down to a quarter of a pixel, and the translation added by each following transform
    /// to the nearest quarter of a pixel.
    pub fn for_bitmap_draw() -> Self {
        Self {
            stack: vec![Transform::default()],
            round_translations: true,
        }
    }

    pub fn push(&mut self, transform: &Transform) {
        let cur_transform = self.transform();
        let mut matrix = cur_transform.matrix * transform.matrix;
        if self.round_translations {
            let is_first = self.stack.len() == 1;
            let round = |from: Twips, to: Twips| {
                let added = i64::from(to.get()) - i64::from(from.get());
                let quarters = if is_first {
                    added.div_euclid(QUARTER_PIXEL)
                } else {
                    (2 * added + QUARTER_PIXEL).div_euclid(2 * QUARTER_PIXEL)
                };
                Twips::new((i64::from(from.get()) + quarters * QUARTER_PIXEL) as i32)
            };
            matrix.tx = round(cur_transform.matrix.tx, matrix.tx);
            matrix.ty = round(cur_transform.matrix.ty, matrix.ty);
        }
        let color_transform = cur_transform.color_transform * transform.color_transform;
        let tz = cur_transform.tz + transform.tz;
        self.stack.push(Transform {
            matrix,
            color_transform,
            // TODO: Merge perspective_projections from cur_transform and transform properly
            perspective_projection: Default::default(),
            tz,
        });
    }

    /// Pushes the current transform again without its color transform,
    /// which is returned.
    ///
    /// What is drawn until the matching `pop` makes up a group, and the
    /// color transform is for whoever draws the group.
    pub fn push_without_color_transform(&mut self) -> ColorTransform {
        let mut transform = self.transform();
        let color_transform = std::mem::take(&mut transform.color_transform);
        self.stack.push(transform);
        color_transform
    }

    pub fn pop(&mut self) {
        assert!(self.stack.len() > 1, "Transform stack underflow");
        self.stack.pop();
    }

    pub fn transform(&self) -> Transform {
        self.stack[self.stack.len() - 1].clone()
    }
}

impl Default for TransformStack {
    fn default() -> Self {
        TransformStack::new()
    }
}
