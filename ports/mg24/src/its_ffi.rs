
use core::{
    cell::{Cell, RefCell, RefMut},
    ffi::c_void,
    marker::{PhantomData, PhantomPinned},
    mem::MaybeUninit,
    pin::Pin,
};
use manekey::application::{
    ObjectBackend, ObjectError,
    uid_storage::{Error, UidStorage},
};

#[repr(C)]
struct Callbacks {
    context: *mut c_void,
    set: unsafe extern "C" fn(*mut c_void, u64, *const u8, usize, u32) -> i32,
    get: unsafe extern "C" fn(*mut c_void, u64, usize, *mut u8, usize) -> i32,
    size: unsafe extern "C" fn(*mut c_void, u64, *mut usize) -> i32,
    remove: unsafe extern "C" fn(*mut c_void, u64) -> i32,
}
unsafe extern "C" {
    fn manekey_mg24_its_bind(owner: *const Callbacks) -> i32;
}

pub struct Owner<B, const S: usize, const N: usize> {
    storage: RefCell<MaybeUninit<UidStorage<B, S, N>>>,
    initialized: bool,
    registered: Cell<bool>,
    _pin: PhantomPinned,
}
impl<
    M: manekey::application::snapshot::SnapshotStorage,
    const C: usize,
    const S: usize,
    const N: usize,
> Owner<manekey::application::snapshot::ObjectSnapshot<M, C>, S, N>
{


    pub fn initialize_snapshot_in_place(
        destination: &mut MaybeUninit<Self>,
        medium: M,
        owner: manekey::application::ApplicationId,
    ) -> Result<&mut Self, Error> {
        let pointer = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).storage).write(RefCell::new(MaybeUninit::uninit()));
            core::ptr::addr_of_mut!((*pointer).initialized).write(false);
            core::ptr::addr_of_mut!((*pointer).registered).write(Cell::new(false));
            core::ptr::addr_of_mut!((*pointer)._pin).write(PhantomPinned);
            let value = &mut *pointer;
            if let Err(error) =
                UidStorage::initialize_snapshot_in_place(value.storage.get_mut(), medium, owner)
            {
                core::ptr::drop_in_place(pointer);
                return Err(error);
            }
            value.initialized = true;
            Ok(value)
        }
    }
}
impl<B: ObjectBackend, const S: usize, const N: usize> Owner<B, S, N> {
    pub const fn new(storage: UidStorage<B, S, N>) -> Self {
        Self {
            storage: RefCell::new(MaybeUninit::new(storage)),
            initialized: true,
            registered: Cell::new(false),
            _pin: PhantomPinned,
        }
    }

    fn borrow_storage(&self) -> Result<RefMut<'_, UidStorage<B, S, N>>, Error> {
        if !self.initialized {
            return Err(ObjectError::Io.into());
        }
        let slot = self
            .storage
            .try_borrow_mut()
            .map_err(|_| Error::Storage(ObjectError::Io))?;
        Ok(RefMut::map(slot, |slot| unsafe { slot.assume_init_mut() }))
    }







    pub unsafe fn bind(self: Pin<&mut Self>) -> Result<Binding<'_, B, S, N>, ObjectError> {
        if !self.as_ref().get_ref().initialized {
            return Err(ObjectError::Io);
        }
        let callbacks = Callbacks {
            context: core::ptr::from_ref(self.as_ref().get_ref())
                .cast_mut()
                .cast(),
            set: set::<B, S, N>,
            get: get::<B, S, N>,
            size: size::<B, S, N>,
            remove: remove::<B, S, N>,
        };
        if unsafe { manekey_mg24_its_bind(&callbacks) } != 1 {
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
    if unsafe { manekey_mg24_its_bind(core::ptr::null()) } != 1 {

        loop {
            core::hint::spin_loop();
        }
    }
}
impl<B, const S: usize, const N: usize> Drop for Owner<B, S, N> {
    fn drop(&mut self) {
        if self.registered.get() {
            unregister();
        }
        if self.initialized {
            unsafe { self.storage.get_mut().assume_init_drop() };
        }
    }
}

pub struct Binding<'a, B, const S: usize, const N: usize> {
    owner: Pin<&'a mut Owner<B, S, N>>,
    _local: PhantomData<*mut ()>,
}
impl<B: ObjectBackend, const S: usize, const N: usize> Binding<'_, B, S, N> {
    pub fn with_storage<R>(
        &self,
        f: impl FnOnce(&mut UidStorage<B, S, N>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let mut storage = self
            .owner
            .as_ref()
            .get_ref()
            .borrow_storage()
            .map_err(|_| Error::Storage(ObjectError::Io))?;
        f(&mut storage)
    }
}
impl<B, const S: usize, const N: usize> Drop for Binding<'_, B, S, N> {
    fn drop(&mut self) {
        unregister();
        self.owner.as_ref().get_ref().registered.set(false);
    }
}
fn status(result: Result<(), Error>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(Error::InvalidArgument) => -135,
        Err(Error::UnsupportedFlags | Error::Storage(ObjectError::Unsupported)) => -134,
        Err(Error::Storage(ObjectError::Missing)) => -140,
        Err(Error::Storage(ObjectError::Denied)) => -133,
        Err(Error::Storage(ObjectError::Full)) => -142,
        Err(Error::Storage(ObjectError::BufferTooSmall)) => -138,
        Err(Error::Storage(ObjectError::Corrupt)) => -152,
        Err(Error::Storage(ObjectError::Io | ObjectError::Expired)) => -146,
    }
}










unsafe fn access<B: ObjectBackend, const S: usize, const N: usize>(
    context: *mut c_void,
    f: impl FnOnce(&mut UidStorage<B, S, N>) -> Result<(), Error>,
) -> i32 {
    if context.is_null() {
        return -146;
    }

    let owner = unsafe { &*context.cast::<Owner<B, S, N>>() };
    match owner.borrow_storage() {
        Ok(mut storage) => status(f(&mut storage)),
        Err(_) => -146,
    }
}
unsafe extern "C" fn set<B: ObjectBackend, const S: usize, const N: usize>(
    context: *mut c_void,
    uid: u64,
    data: *const u8,
    len: usize,
    flags: u32,
) -> i32 {
    if len > isize::MAX as usize || (data.is_null() && len != 0) {
        return -135;
    }
    let data = if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    unsafe { access::<B, S, N>(context, |s| s.set(uid, data, flags)) }
}
unsafe extern "C" fn get<B: ObjectBackend, const S: usize, const N: usize>(
    context: *mut c_void,
    uid: u64,
    offset: usize,
    out: *mut u8,
    len: usize,
) -> i32 {
    if len > isize::MAX as usize || (out.is_null() && len != 0) {
        return -135;
    }
    let out = if len == 0 {
        &mut []
    } else {
        unsafe { core::slice::from_raw_parts_mut(out, len) }
    };
    out.fill(0);
    unsafe { access::<B, S, N>(context, |s| s.get(uid, offset, out)) }
}
unsafe extern "C" fn size<B: ObjectBackend, const S: usize, const N: usize>(
    context: *mut c_void,
    uid: u64,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return -135;
    }
    unsafe {
        *out = 0;
        access::<B, S, N>(context, |s| {
            *out = s.size(uid)?;
            Ok(())
        })
    }
}
unsafe extern "C" fn remove<B: ObjectBackend, const S: usize, const N: usize>(
    context: *mut c_void,
    uid: u64,
) -> i32 {
    unsafe { access::<B, S, N>(context, |s| s.remove(uid)) }
}
