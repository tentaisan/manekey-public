



pub const UART_IRQ_PRIORITY: u8 = 0x30;


pub fn cold_context_allowed(exception: u32, interrupts_masked: bool) -> bool {
    exception == 0 && interrupts_masked
}


pub fn uart_start_context_allowed(exception: u32, interrupts_masked: bool, task: bool) -> bool {
    exception == 0 && (!interrupts_masked || task)
}


pub fn uart_control_aliases(ppusatd0: u32) -> Option<(usize, usize)> {
    if ppusatd0 & (1 << 20) == 0 {
        return None;
    }
    let cmu = if ppusatd0 & (1 << 2) != 0 { 0x4000_8000 } else { 0x5000_8000 };
    let gpio = if ppusatd0 & (1 << 12) != 0 { 0x4003_c000 } else { 0x5003_c000 };
    Some((cmu, gpio))
}


pub fn uart_gpio_ready(model: u32, dout: u32, tx: u32, rx: u32, routeen: u32) -> bool {
    model & 0xff00_0000 == 0x1400_0000
        && dout & (1 << 6) != 0
        && tx & 0x000f_0003 == 0x0006_0002
        && rx & 0x000f_0003 == 0x0007_0002
        && routeen & 0x14 == 0x14
}

pub fn uart_irq_start_allowed(
    vector_ready: bool,
    masked: bool,
    exception: u32,
    enabled: bool,
    pending: bool,
    rx_active: bool,
) -> bool {
    vector_ready && cold_context_allowed(exception, masked) && !enabled && !pending && !rx_active
}


pub fn reset_pclk_hz(
    sysclkctrl: u32,
    hfrco_ctrl: u32,
    hfrco_cal: u32,
    factory_19mhz_cal: u32,
    dpll_en: u32,
) -> Option<u32> {
    if sysclkctrl != 2
        || hfrco_ctrl != 0
        || dpll_en != 0
        || matches!(factory_19mhz_cal, 0 | u32::MAX)
        || hfrco_cal != factory_19mhz_cal
    {
        return None;
    }
    Some(19_000_000)
}

pub fn divider_field(pclk_hz: u32, baud: u32) -> Option<u32> {
    let denominator = u64::from(baud) * 16;
    if denominator == 0 || u64::from(pclk_hz) < denominator {
        return None;
    }

    let units = (32 * u64::from(pclk_hz) + denominator / 2) / denominator;
    let field = units.checked_sub(32)?;
    if field > 0x000f_ffff {
        return None;
    }
    Some(field as u32)
}
