use super::{Driver, DriverError, Link, Provisioned};
use crate::{Error, packet};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn profile(profile: &Provisioned, slot: u8) -> Result<(), Error> {
    profile.config.admit_runtime(0)?;
    if profile.config.slot_words(5)? != (0x008f, 0x001c) {
        return Err(Error::UnsupportedPolicy);
    }
    if !(3..=4).contains(&slot) || profile.config.slot_words(slot)? != (0x458f, 0x0018) {
        return Err(Error::UnsupportedPolicy);
    }
    Ok(())
}

fn session_key(update: &[u8; 32], nonce: &[u8; 32], serial: &[u8; 9]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0; 96]);
    input[..32].copy_from_slice(update);
    input[32..36].copy_from_slice(&[0x15, 2, 5, 0]);
    input[36..39].copy_from_slice(&[serial[8], serial[0], serial[1]]);
    input[64..].copy_from_slice(nonce);
    Zeroizing::new(Sha256::digest(&*input).into())
}

fn random_temp_key(random: &[u8; 32], input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut digest = Sha256::new();
    digest.update(random);
    digest.update(input);
    digest.update([0x16, 0, 0]);
    Zeroizing::new(digest.finalize().into())
}

fn encrypted_update(
    key: &[u8; 32],
    temp: &[u8; 32],
    serial: &[u8; 9],
    slot: u8,
) -> Zeroizing<[u8; 64]> {
    let mut input = Zeroizing::new([0; 96]);
    input[..32].copy_from_slice(temp);
    input[32..36].copy_from_slice(&[0x12, 0x82, slot << 3, 0]);
    input[36..39].copy_from_slice(&[serial[8], serial[0], serial[1]]);
    input[64..].copy_from_slice(key);
    let mac = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(&*input)));
    let mut output = Zeroizing::new([0; 64]);
    for i in 0..32 {
        output[i] = key[i] ^ temp[i];
    }
    output[32..].copy_from_slice(&*mac);
    output
}

impl<L: Link> Driver<L> {

    pub async fn random(
        &mut self,
        selected: &Provisioned,
        out: &mut [u8; 32],
    ) -> Result<(), DriverError<L::Error>> {
        self.random_with_config(selected.config(), out).await
    }



    pub async fn random_with_config(
        &mut self,
        config: &crate::Config,
        out: &mut [u8; 32],
    ) -> Result<(), DriverError<L::Error>> {
        out.fill(0);
        self.enter()?;
        let result = async {
            self.verify_config(config).await?;
            let mut command = [0; 8];
            packet(0x1b, 0, 0, &[], &mut command).map_err(DriverError::Protocol)?;
            self.exchange(&command, 50, 32, out).await?;
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.stopped = false;
        } else {
            out.fill(0);
        }
        result
    }

    pub async fn replace_update_key(
        &mut self,
        selected: &Provisioned,
        key: &[u8; 32],
    ) -> Result<(), DriverError<L::Error>> {
        profile(selected, 3).map_err(DriverError::Protocol)?;
        self.enter()?;
        let result = async {
            self.verify_profile(selected).await?;
            let mut command = Zeroizing::new([0; 40]);
            packet(0x12, 0x82, 5 << 3, key, &mut *command).map_err(DriverError::Protocol)?;
            self.exchange(&*command, 50, 0, &mut []).await?;
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.stopped = false;
        }
        result
    }

    pub async fn replace_aes_key(
        &mut self,
        selected: &Provisioned,
        slot: u8,
        key: &[u8; 32],
        update: &[u8; 32],
        nonce: &[u8; 32],
    ) -> Result<(), DriverError<L::Error>> {
        profile(selected, slot).map_err(DriverError::Protocol)?;
        self.enter()?;
        let result = async {
            self.verify_profile(selected).await?;
            let mut command = Zeroizing::new([0; 72]);
            let n =
                packet(0x16, 0, 0, &nonce[..20], &mut *command).map_err(DriverError::Protocol)?;
            let mut random = Zeroizing::new([0; 32]);
            self.exchange(&command[..n], 50, 32, &mut *random).await?;
            let initial = random_temp_key(&random, &nonce[..20]);
            let n = packet(0x15, 2, 5, &[], &mut *command).map_err(DriverError::Protocol)?;
            self.exchange(&command[..n], 25, 0, &mut []).await?;
            let temp = session_key(update, &initial, &selected.config.serial());
            let data = encrypted_update(key, &temp, &selected.config.serial(), slot);
            let n = packet(0x12, 0x82, u16::from(slot) << 3, &*data, &mut *command)
                .map_err(DriverError::Protocol)?;
            self.exchange(&command[..n], 50, 0, &mut []).await?;
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.stopped = false;
        }
        result
    }
    pub async fn aes_block(
        &mut self,
        selected: &Provisioned,
        slot: u8,
        block: u8,
        decrypt: bool,
        input: &[u8; 16],
        output: &mut [u8; 16],
    ) -> Result<(), DriverError<L::Error>> {
        output.fill(0);
        profile(selected, slot).map_err(DriverError::Protocol)?;
        if block > 1 {
            return Err(DriverError::Protocol(Error::Parameter));
        }
        self.enter()?;
        let result = async {
            self.verify_profile(selected).await?;
            let mut command = Zeroizing::new([0; 24]);
            packet(
                0x51,
                (block << 6) | u8::from(decrypt),
                u16::from(slot),
                input,
                &mut *command,
            )
            .map_err(DriverError::Protocol)?;
            self.exchange(&*command, 25, 16, output).await?;
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.stopped = false;
        } else {
            output.fill(0);
        }
        result
    }
}
