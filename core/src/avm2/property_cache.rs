//! Inline caches for property lookups

use crate::avm2::Multiname;
use crate::avm2::property::Property;
use crate::avm2::vtable::VTable;

use gc_arena::{Collect, Gc};
use std::cell::Cell;

/// The traits last found by a single op that looks up a static multiname.
///
/// The traits of a vtable never change after its creation, so the result of
/// `VTable::get_trait` only depends on the vtable and the multiname. The vtables
/// are remembered by their ID, which keeps this cache from holding on to them.
#[derive(Collect)]
#[collect(no_drop)]
pub struct PropertyCache<'gc> {
    multiname: Gc<'gc, Multiname<'gc>>,

    #[collect(require_static)]
    entries: [CacheEntry; 2],
}

#[derive(Default)]
struct CacheEntry {
    /// The ID of the vtable, or zero if this entry is unused.
    vtable_id: Cell<u64>,

    /// The result of the lookup, including not finding any trait.
    property: Cell<Option<Property>>,
}

impl<'gc> PropertyCache<'gc> {
    pub fn new(multiname: Gc<'gc, Multiname<'gc>>) -> Self {
        assert!(!multiname.has_lazy_component());

        Self {
            multiname,
            entries: Default::default(),
        }
    }

    pub fn multiname(&self) -> Gc<'gc, Multiname<'gc>> {
        self.multiname
    }

    /// Equivalent to calling `VTable::get_trait` with this cache's multiname.
    #[inline]
    pub fn get_trait(&self, vtable: VTable<'gc>) -> Option<Property> {
        let vtable_id = vtable.id();

        for entry in &self.entries {
            if entry.vtable_id.get() == vtable_id {
                return entry.property.get();
            }
        }

        self.look_up_trait(vtable)
    }

    #[inline(never)]
    fn look_up_trait(&self, vtable: VTable<'gc>) -> Option<Property> {
        let property = vtable.get_trait(&self.multiname);

        let [first, second] = &self.entries;
        second.vtable_id.set(first.vtable_id.get());
        second.property.set(first.property.get());
        first.vtable_id.set(vtable.id());
        first.property.set(property);

        property
    }
}
