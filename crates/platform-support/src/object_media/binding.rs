


use super::{Flash, Layout, Objects};
use manekey::{application::ObjectError, crypto_service::entropy::EntropySource};
use zeroize::Zeroizing;

#[cfg(feature = "object-media-alloc")]
pub type BoxedObjects<F, const N: usize, const C: usize> = alloc::boxed::Box<Objects<F, N, C>>;




#[derive(Clone, Copy)]
pub struct Binding<const N: usize, const C: usize> {
    layout: Layout,
}
impl<const N: usize, const C: usize> Binding<N, C> {
    pub const fn new(layout: Layout) -> Self {
        Self { layout }
    }

    pub const fn layout(&self) -> Layout {
        self.layout
    }

    #[inline(never)]
    pub fn open<F: Flash + Clone, E: EntropySource>(
        self,
        flash: F,
        entropy: &mut E,
        setup: bool,
    ) -> Result<(Objects<F, N, C>, Zeroizing<[u8; 32]>), ObjectError> {
        super::open(flash, entropy, setup, self.layout)
    }

    #[cfg(feature = "object-media-alloc")]
    #[inline(never)]
    pub fn open_boxed<F: Flash + Clone, E: EntropySource>(
        self,
        flash: F,
        entropy: &mut E,
        setup: bool,
    ) -> Result<(BoxedObjects<F, N, C>, Zeroizing<[u8; 32]>), ObjectError> {
        super::open_boxed(flash, entropy, setup, self.layout)
    }





















}
