use super::{Config, Error, ReadOnlyCommand, RuntimeCommand, WAKE, response};

#[cfg(feature = "symmetric")]
#[path = "symmetric.rs"]
mod symmetric;


#[allow(async_fn_in_trait)]
pub trait Link {
    type Error;
    async fn wake(&mut self) -> Result<[u8; 4], Self::Error>;
    async fn write(&mut self, command: &[u8]) -> Result<(), Self::Error>;

    async fn read_packet(&mut self, output: &mut [u8]) -> Result<usize, Self::Error>;
    async fn delay_ms(&mut self, millis: u32) -> Result<(), Self::Error>;
}

impl<L: Link + ?Sized> Link for &mut L {
    type Error = L::Error;
    async fn wake(&mut self) -> Result<[u8; 4], Self::Error> {
        (**self).wake().await
    }
    async fn write(&mut self, command: &[u8]) -> Result<(), Self::Error> {
        (**self).write(command).await
    }
    async fn read_packet(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        (**self).read_packet(output).await
    }
    async fn delay_ms(&mut self, millis: u32) -> Result<(), Self::Error> {
        (**self).delay_ms(millis).await
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DriverError<E> {
    Transport(E),
    Protocol(Error),
    Stopped,
    ChangedConfiguration,
}


pub struct Provisioned {
    config: Config,
    slots: u16,
}
impl Provisioned {
    pub fn new(config: Config, slots: &[u8]) -> Result<Self, Error> {
        if slots.is_empty() {
            return Err(Error::Parameter);
        }
        let mut mask = 0;
        for slot in slots {
            config.admit_runtime(*slot)?;
            if mask & (1 << slot) != 0 {
                return Err(Error::Parameter);
            }
            mask |= 1 << slot;
        }
        Ok(Self {
            config,
            slots: mask,
        })
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    fn check(&self, slot: u8) -> Result<(), Error> {
        if slot >= 16 || self.slots & (1 << slot) == 0 {
            return Err(Error::Parameter);
        }
        self.config.admit_runtime(slot)
    }
}


pub struct Driver<L> {
    link: L,
    stopped: bool,
}
impl<L: Link> Driver<L> {

    #[cfg(feature = "verify-external")]
    pub async fn verify_external(
        &mut self,
        profile: &Provisioned,
        digest: &[u8; 32],
        signature: &[u8; 64],
        public: &[u8; 64],
    ) -> Result<(), DriverError<L::Error>> {
        self.enter()?;
        let result = async {
            self.verify_profile(profile).await?;
            let mut command = [0; 136];
            // Nonce passthrough into TempKey; Verify external uses curve id P-256.
            let n =
                crate::packet(0x16, 3, 0, digest, &mut command).map_err(DriverError::Protocol)?;
            self.exchange(&command[..n], 25, 0, &mut []).await?;
            let mut data = [0; 128];
            data[..64].copy_from_slice(signature);
            data[64..].copy_from_slice(public);
            let n =
                crate::packet(0x45, 2, 4, &data, &mut command).map_err(DriverError::Protocol)?;
            self.exchange(&command[..n], 120, 0, &mut []).await?;
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.stopped = false;
        }
        result
    }
    pub const fn new(link: L) -> Self {
        Self {
            link,
            stopped: false,
        }
    }
    pub fn stopped(&self) -> bool {
        self.stopped
    }
    pub fn into_link(self) -> L {
        self.link
    }
    fn enter(&mut self) -> Result<(), DriverError<L::Error>> {
        if self.stopped {
            return Err(DriverError::Stopped);
        }
        // Cancellation or any unknown result leaves the worker stopped.
        self.stopped = true;
        Ok(())
    }
    async fn exchange(
        &mut self,
        packet: &[u8],
        delay: u32,
        expected: usize,
        out: &mut [u8],
    ) -> Result<usize, DriverError<L::Error>> {
        self.link
            .write(packet)
            .await
            .map_err(DriverError::Transport)?;
        self.link
            .delay_ms(delay)
            .await
            .map_err(DriverError::Transport)?;
        let mut reply = [0; 67];
        let size = self
            .link
            .read_packet(&mut reply)
            .await
            .map_err(DriverError::Transport)?;
        let raw = reply
            .get(..size)
            .ok_or(DriverError::Protocol(Error::Length))?;
        let data = response(raw, expected).map_err(DriverError::Protocol)?;
        if data.len() > out.len() {
            return Err(DriverError::Protocol(Error::Length));
        }
        out[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }
    async fn inspect_inner(&mut self) -> Result<Config, DriverError<L::Error>> {
        let wake = self.link.wake().await.map_err(DriverError::Transport)?;
        if wake != WAKE {
            return Err(DriverError::Protocol(Error::Status(wake[1])));
        }
        let mut revision = [0; 4];
        let info = ReadOnlyCommand::Revision
            .encode()
            .map_err(DriverError::Protocol)?;
        self.exchange(&info, 5, 4, &mut revision).await?;
        let mut config = [0; 128];
        for block in 0..4 {
            let cmd = ReadOnlyCommand::ConfigBlock(block)
                .encode()
                .map_err(DriverError::Protocol)?;
            self.exchange(
                &cmd,
                5,
                32,
                &mut config[usize::from(block) * 32..usize::from(block + 1) * 32],
            )
            .await?;
        }
        let config = Config::new(config);
        if config.revision() != revision {
            return Err(DriverError::ChangedConfiguration);
        }
        Ok(config)
    }
    pub async fn inspect(&mut self) -> Result<Config, DriverError<L::Error>> {
        self.enter()?;
        let result = self.inspect_inner().await;
        if result.is_ok() {
            self.stopped = false;
        }
        result
    }
    async fn verify_profile(&mut self, profile: &Provisioned) -> Result<(), DriverError<L::Error>> {
        self.verify_config(&profile.config).await
    }
    async fn verify_config(&mut self, config: &Config) -> Result<(), DriverError<L::Error>> {
        if self.inspect_inner().await? != *config {
            return Err(DriverError::ChangedConfiguration);
        }
        Ok(())
    }

    pub async fn generate(
        &mut self,
        profile: &Provisioned,
        slot: u8,
        output: &mut [u8; 64],
    ) -> Result<(), DriverError<L::Error>> {
        output.fill(0);
        profile.check(slot).map_err(DriverError::Protocol)?;
        self.enter()?;
        let result = async {
            self.verify_profile(profile).await?;
            let cmd =
                RuntimeCommand::generate(&profile.config, slot).map_err(DriverError::Protocol)?;
            let mut packet = [0; 8];
            let n = cmd.encode(&mut packet).map_err(DriverError::Protocol)?;
            self.exchange(&packet[..n], 120, 64, output).await?;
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
    pub async fn public_key(
        &mut self,
        profile: &Provisioned,
        slot: u8,
        output: &mut [u8; 64],
    ) -> Result<(), DriverError<L::Error>> {
        output.fill(0);
        profile.check(slot).map_err(DriverError::Protocol)?;
        self.enter()?;
        let result = async {
            self.verify_profile(profile).await?;
            let cmd =
                RuntimeCommand::public_key(&profile.config, slot).map_err(DriverError::Protocol)?;
            let mut packet = [0; 8];
            let n = cmd.encode(&mut packet).map_err(DriverError::Protocol)?;
            self.exchange(&packet[..n], 120, 64, output).await?;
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
    pub async fn sign_digest(
        &mut self,
        profile: &Provisioned,
        slot: u8,
        digest: &[u8; 32],
        output: &mut [u8; 64],
    ) -> Result<(), DriverError<L::Error>> {
        output.fill(0);
        profile.check(slot).map_err(DriverError::Protocol)?;
        self.enter()?;
        let result = async {
            self.verify_profile(profile).await?;
            let mut packet = [0; 40];
            let n = RuntimeCommand::load_digest(&profile.config, slot, digest)
                .map_err(DriverError::Protocol)?
                .encode(&mut packet)
                .map_err(DriverError::Protocol)?;
            self.exchange(&packet[..n], 25, 0, &mut []).await?;
            let n = RuntimeCommand::sign(&profile.config, slot)
                .map_err(DriverError::Protocol)?
                .encode(&mut packet)
                .map_err(DriverError::Protocol)?;
            self.exchange(&packet[..n], 120, 64, output).await?;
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
