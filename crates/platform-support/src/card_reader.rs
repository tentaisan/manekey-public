



pub trait CardReader {
    type Error;
    fn generation(&self) -> u64;
    fn active(&self) -> bool;
    fn recovery_required(&self) -> bool;
    fn invalidate_connection(&mut self) -> Result<(), Self::Error>;
    async fn recover(&mut self) -> Result<(), Self::Error>;
    async fn activate(&mut self) -> Result<bool, Self::Error>;
    async fn transmit_once(
        &mut self,
        command: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Self::Error>;
    async fn release(&mut self) -> Result<(), Self::Error>;

    fn error_label(error: &Self::Error) -> &'static str;
}
