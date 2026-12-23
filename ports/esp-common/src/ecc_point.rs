
use core::cell::Cell;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use esp_hal::ecc::EllipticCurve;
use manekey::crypto_service::p256::{
    P256PointOperations, p256_private_scalar_is_valid, p256_public_point_is_valid,
};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

pub static P256_HW: C2P256 = C2P256 {
    busy: Mutex::new(Cell::new(false)),
};










fn mark(_: u8) {}


































































const GENERATOR: [u8; 65] = [
    4, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

pub struct C2P256 {
    busy: Mutex<CriticalSectionRawMutex, Cell<bool>>,
}


pub fn self_test_stage() -> u8 {
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    let mut point = [0u8; 65];
    let mut shared = [0u8; 32];
    if P256_HW.public_key(&scalar, &mut point).is_err() {
        return 1;
    }


    if point != GENERATOR {
        return 2;
    }
    if P256_HW.ecdh(&scalar, &point, &mut shared).is_err() {
        return 3;
    }
    if shared != GENERATOR[1..33] {
        return 4;
    }
    let mut last = manekey::crypto_service::p256::P256_ORDER;
    last[31] -= 1;
    let expected_negative_y = [
        0xb0, 0x1c, 0xbd, 0x1c, 0x01, 0xe5, 0x80, 0x65, 0x71, 0x18, 0x14, 0xb5, 0x83, 0xf0, 0x61,
        0xe9, 0xd4, 0x31, 0xcc, 0xa9, 0x94, 0xce, 0xa1, 0x31, 0x34, 0x49, 0xbf, 0x97, 0xc8, 0x40,
        0xae, 0x0a,
    ];
    if P256_HW.public_key(&last, &mut point).is_err()
        || point[1..33] != GENERATOR[1..33]
        || point[33..] != expected_negative_y
    {
        return 5;
    }
    0
}

struct BusyGuard<'a>(&'a C2P256);
impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.lock(|busy| busy.set(false));
    }
}

impl C2P256 {
    fn multiply(&self, scalar: &[u8; 32], point: &[u8; 65], out: &mut [u8; 65]) -> Result<(), ()> {
        out.fill(0);
        mark(1);
        if !p256_private_scalar_is_valid(scalar) || !p256_public_point_is_valid(point) {
            return Err(());
        }
        mark(2);
        let acquired = self.busy.lock(|busy| {
            if busy.get() {
                false
            } else {
                busy.set(true);
                true
            }
        });
        if !acquired {
            return Err(());
        }
        let _guard = BusyGuard(self);
        mark(3);
        // The HAL uses little-endian ECC operands; SEC1 and our API use big-endian.
        // The C2 HAL path returned the x-coordinate of 2*G for 1*G. Run a
        // multiplication with 2, then select the input point for scalar 1.
        let mut one = [0u8; 32];
        one[31] = 1;
        let is_one = scalar.ct_eq(&one);
        let mut k = Zeroizing::new(*scalar);
        k[31] = u8::conditional_select(&k[31], &2, is_one);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&point[1..33]);
        y.copy_from_slice(&point[33..65]);
        k.reverse();
        x.reverse();
        y.reverse();
        let mut result_x = Zeroizing::new([0u8; 32]);
        let mut result_y = Zeroizing::new([0u8; 32]);
        let valid;
        {
            let mut op = EllipticCurve::P256
                .affine_point_verification_multiplication(&k[..], &x, &y)
                .map_err(|_| ())?
                .with_affine_point_result(&mut result_x[..], &mut result_y[..])
                .map_err(|_| ())?;
            let mut handle = op.process();
            mark(4);
            let deadline = Instant::now() + Duration::from_millis(500);
            while !handle.poll() {
                if Instant::now() >= deadline {
                    mark(5);
                    drop(handle);
                    return Err(());
                }
            }
            drop(handle);
            valid = op.point_on_curve();
        }
        if !valid {
            mark(6);
            return Err(());
        }
        result_x.reverse();
        result_y.reverse();
        out[0] = 4;
        out[1..33].copy_from_slice(&result_x[..]);
        out[33..].copy_from_slice(&result_y[..]);
        for (result, original) in out.iter_mut().zip(point) {
            *result = u8::conditional_select(result, original, is_one);
        }
        if !p256_public_point_is_valid(out) {
            mark(7);
            out.fill(0);
            return Err(());
        }
        mark(8);
        Ok(())
    }
}

impl P256PointOperations for C2P256 {
    fn public_key(&self, scalar: &[u8; 32], out: &mut [u8; 65]) -> Result<(), ()> {
        self.multiply(scalar, &GENERATOR, out)
    }
    fn ecdh(&self, scalar: &[u8; 32], peer: &[u8; 65], out: &mut [u8; 32]) -> Result<(), ()> {
        out.fill(0);
        let mut result = Zeroizing::new([0u8; 65]);
        self.multiply(scalar, peer, &mut result)?;
        out.copy_from_slice(&result[1..33]);
        Ok(())
    }
}
