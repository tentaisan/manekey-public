

use crate::bond_record::{
    BLE_BOND_JOURNAL_PAGE_LEN, StoredBleBondRecord, decode_journal_page, encode_journal_page,
};
use manekey::paired_journal::{Banks, Error, PairedJournal};
use zeroize::Zeroizing;

const OWNER: [u8; 8] = *b"N52BOND1";

pub struct BondJournal<B: Banks>(PairedJournal<B, BLE_BOND_JOURNAL_PAGE_LEN>);

impl<B: Banks> BondJournal<B> {

    pub fn open(banks: B) -> Result<Self, Error> {
        let journal = PairedJournal::open(banks, OWNER)?;
        if journal.has_committed_bank() {
            return Ok(Self(journal));
        }
        let mut banks = journal.into_backend();
        if !banks.supports_verify_erased() {
            return Err(Error::Invalid);
        }
        banks.verify_erased(0)?;
        banks.verify_erased(1)?;
        PairedJournal::open(banks, OWNER).map(Self)
    }

    pub fn load(&mut self) -> Result<Option<StoredBleBondRecord>, Error> {
        let mut page = Zeroizing::new([0xff; BLE_BOND_JOURNAL_PAGE_LEN]);
        self.0.read(0, 0, &mut page)?;
        if page.iter().all(|byte| *byte == 0xff) {
            return Ok(None);
        }
        decode_journal_page(&page).map(Some).ok_or(Error::Invalid)
    }


    pub fn store(&mut self, record: StoredBleBondRecord) -> Result<(), Error> {
        let page = Zeroizing::new(encode_journal_page(record));
        self.0.stage(0, 0, &page)?;
        self.0.commit(0, 0)
    }

    pub fn into_backend(self) -> B {
        self.0.into_backend()
    }
}
