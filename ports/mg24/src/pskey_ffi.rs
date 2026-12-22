
use crate::pskey::Keys;
use core::{
    cell::{Cell, RefCell, RefMut},
    ffi::c_void,
    marker::{PhantomData, PhantomPinned},
    mem::MaybeUninit,
    pin::Pin,
};
use manekey::application::{ObjectBackend, ObjectError, ObjectInventory};

#[repr(C)]
struct Callbacks {
    context: *mut c_void,
    ready: unsafe extern "C" fn(*mut c_void) -> u32,
    remove: unsafe extern "C" fn(*mut c_void, u32) -> u32,
    read: unsafe extern "C" fn(*mut c_void, u32, *mut u8, usize) -> u32,
    write: unsafe extern "C" fn(*mut c_void, u32, *const u8, usize) -> u32,
    enumerate: unsafe extern "C" fn(*mut c_void, u32, u32, *mut u32, usize, *mut usize) -> u32,
    size: unsafe extern "C" fn(*mut c_void, u32, *mut usize) -> u32,
}
unsafe extern "C" {
    fn manekey_mg24_pskey_bind(owner: *const Callbacks) -> i32;
}

pub struct Owner<B> {
    keys: RefCell<MaybeUninit<Keys<B>>>,
    initialized: bool,
    registered: Cell<bool>,
    _pin: PhantomPinned,
}
impl<M: manekey::application::snapshot::SnapshotStorage, const C: usize>
    Owner<manekey::application::snapshot::ObjectSnapshot<M, C>>
{


    pub fn initialize_snapshot_in_place(
        destination: &mut MaybeUninit<Self>,
        medium: M,
        owner: manekey::application::ApplicationId,
    ) -> Result<&mut Self, ObjectError> {
        let pointer = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).keys).write(RefCell::new(MaybeUninit::uninit()));
            core::ptr::addr_of_mut!((*pointer).initialized).write(false);
            core::ptr::addr_of_mut!((*pointer).registered).write(Cell::new(false));
            core::ptr::addr_of_mut!((*pointer)._pin).write(PhantomPinned);
            let value = &mut *pointer;
            if let Err(error) =
                Keys::initialize_snapshot_in_place(value.keys.get_mut(), medium, owner)
            {
                core::ptr::drop_in_place(pointer);
                return Err(error);
            }
            value.initialized = true;
            Ok(value)
        }
    }
}
impl<B: ObjectBackend> Owner<B> {
    pub const fn new(keys: Keys<B>) -> Self {
        Self {
            keys: RefCell::new(MaybeUninit::new(keys)),
            initialized: true,
            registered: Cell::new(false),
            _pin: PhantomPinned,
        }
    }

    fn borrow_keys(&self) -> Result<RefMut<'_, Keys<B>>, ObjectError> {
        if !self.initialized {
            return Err(ObjectError::Io);
        }
        let slot = self.keys.try_borrow_mut().map_err(|_| ObjectError::Io)?;

        Ok(RefMut::map(slot, |slot| unsafe { slot.assume_init_mut() }))
    }









    pub unsafe fn bind(self: Pin<&mut Self>) -> Result<Binding<'_, B>, ObjectError>
    where
        B: ObjectInventory,
    {
        if !self.as_ref().get_ref().initialized {
            return Err(ObjectError::Io);
        }
        let callbacks = Callbacks {
            context: core::ptr::from_ref(self.as_ref().get_ref())
                .cast_mut()
                .cast(),
            ready: ready::<B>,
            remove: remove::<B>,
            read: read::<B>,
            write: write::<B>,
            enumerate: enumerate::<B>,
            size: size::<B>,
        };
        if unsafe { manekey_mg24_pskey_bind(&callbacks) } != 1 {
            return Err(ObjectError::Denied);
        }
        self.as_ref().get_ref().registered.set(true);
        Ok(Binding {
            owner: self,
            _local: PhantomData,
        })
    }
}

fn unregister() {
    if unsafe { manekey_mg24_pskey_bind(core::ptr::null()) } != 1 {

        loop {
            core::hint::spin_loop();
        }
    }
}
impl<B> Drop for Owner<B> {
    fn drop(&mut self) {
        if self.registered.get() {
            unregister();
        }
        if self.initialized {
            unsafe { self.keys.get_mut().assume_init_drop() };
        }
    }
}


pub struct Binding<'a, B> {
    owner: Pin<&'a mut Owner<B>>,
    _local: PhantomData<*mut ()>,
}
impl<B: ObjectBackend> Binding<'_, B> {
    pub fn with_keys<R>(
        &self,
        f: impl FnOnce(&mut Keys<B>) -> Result<R, ObjectError>,
    ) -> Result<R, ObjectError> {
        let mut keys = self
            .owner
            .as_ref()
            .get_ref()
            .borrow_keys()
            .map_err(|_| ObjectError::Io)?;
        f(&mut keys)
    }
}
impl<B> Drop for Binding<'_, B> {
    fn drop(&mut self) {
        unregister();
        self.owner.as_ref().get_ref().registered.set(false);
    }
}
fn status(result: Result<(), ObjectError>) -> u32 {
    match result {
        Ok(()) => 0,
        Err(ObjectError::Missing) => 1,
        Err(ObjectError::Denied) => 2,
        Err(_) => 3,
    }
}
unsafe extern "C" fn size<B: ObjectBackend>(
    context: *mut c_void,
    key: u32,
    length: *mut usize,
) -> u32 {
    if context.is_null() || length.is_null() || !length.is_aligned() {
        return 3;
    }
    unsafe { length.write(0) };
    let owner = unsafe { &*context.cast::<Owner<B>>() };
    let Ok(mut keys) = owner.borrow_keys() else {
        return 3;
    };
    match keys.size(key) {
        Ok(value) => {
            unsafe { length.write(value) };
            0
        }
        Err(error) => status(Err(error)),
    }
}
unsafe extern "C" fn ready<B: ObjectBackend>(context: *mut c_void) -> u32 {
    if context.is_null() {
        return 3;
    }

    let owner = unsafe { &*context.cast::<Owner<B>>() };
    match owner.borrow_keys() {
        Ok(mut keys) => status(keys.ready()),
        Err(_) => 3,
    }
}
unsafe extern "C" fn remove<B: ObjectBackend>(context: *mut c_void, key: u32) -> u32 {
    if context.is_null() {
        return 3;
    }
    let owner = unsafe { &*context.cast::<Owner<B>>() };
    match owner.borrow_keys() {
        Ok(mut keys) => status(keys.remove(key)),
        Err(_) => 3,
    }
}

unsafe extern "C" fn read<B: ObjectBackend>(
    context: *mut c_void,
    key: u32,
    output: *mut u8,
    size: usize,
) -> u32 {
    if context.is_null() || size > isize::MAX as usize || (output.is_null() && size != 0) {
        return 3;
    }


    let owner = unsafe { &*context.cast::<Owner<B>>() };
    let output = if size == 0 {
        &mut []
    } else {
        unsafe { core::slice::from_raw_parts_mut(output, size) }
    };
    let Ok(mut keys) = owner.borrow_keys() else {
        return 3;
    };
    match keys.read(key, output) {
        Ok(n) if n == size => 0,
        Ok(_) | Err(ObjectError::BufferTooSmall) => 4,
        Err(error) => status(Err(error)),
    }
}

unsafe extern "C" fn write<B: ObjectBackend>(
    context: *mut c_void,
    key: u32,
    value: *const u8,
    size: usize,
) -> u32 {
    if context.is_null() || size > isize::MAX as usize || (value.is_null() && size != 0) {
        return 3;
    }

    let owner = unsafe { &*context.cast::<Owner<B>>() };
    let value = if size == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(value, size) }
    };
    match owner.borrow_keys() {
        Ok(mut keys) => status(keys.write(key, value)),
        Err(_) => 3,
    }
}

unsafe extern "C" fn enumerate<B: ObjectInventory>(
    context: *mut c_void,
    min: u32,
    max: u32,
    output: *mut u32,
    capacity: usize,
    count: *mut usize,
) -> u32 {
    if context.is_null()
        || count.is_null()
        || !count.is_aligned()
        || capacity > isize::MAX as usize / core::mem::size_of::<u32>()
        || (capacity != 0 && (output.is_null() || !output.is_aligned()))
    {
        return 3;
    }

    unsafe { count.write(0) };
    let owner = unsafe { &*context.cast::<Owner<B>>() };
    let output = if capacity == 0 {
        &mut []
    } else {
        unsafe { core::slice::from_raw_parts_mut(output, capacity) }
    };
    let Ok(mut keys) = owner.borrow_keys() else {
        return 3;
    };
    match keys.enumerate(min, max, output) {
        Ok(n) => {
            unsafe { count.write(n) };
            0
        }
        Err(error) => status(Err(error)),
    }
}
