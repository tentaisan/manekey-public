
/// Sole BLE protocol/bond owner sharing the serialized arbiter; Flash mutations must satisfy cross-core XIP exclusion.
async fn run_multi_ble<C, F>(
    controller: C,
    mut control: StatusLedControl,
    mut fido: F,
    mut bond_store: SelectedBleBondStore,
) -> !
where
    C: Controller,
    F: BleFidoProfileHandler,
{
    let profile = FidoBleProfile::manekey();
    let mut resources: HostResources<C, DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(Address::random(profile.address));
    #[cfg(feature = "pico-ble-security")]
    let stack = stack.set_io_capabilities(IoCapabilities::NoInputNoOutput);
    let host = stack.build();
    #[cfg(any(feature = "pico-ble-bond-flash", feature = "rp-composite-tz-nonsecure-ble"))]
    bond_store.load_bonds(|record| {
        let _ = host.add_bond_information(stored_ble_bond_to_trouble(record));
    });
    #[cfg(feature = "pico-ble-security")]
    let admission = BleBondAdmission::from_bonded_only(
        (cfg!(feature = "pico-ble-bonded-only") || cfg!(feature = "rp-composite-tz-nonsecure-ble"))
            && !cfg!(any(
                feature = "rp-composite-cyw43-pairing-experimental",
                feature = "rp2040-composite-cyw43-pairing-experimental",
                any()
            )),
    );
    let runner = host.runner();
    let mut peripheral = host.peripheral();
    let server = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: fido_ble_device_name(&profile),
        appearance: &appearance::UNKNOWN,
    }))
    .unwrap();
    let _ = join(ble_runner(runner), async {
        loop {
            match advertise(&mut peripheral, &server, &profile).await {
                Ok(conn) => {
                    info!("multi-transport BLE connected");
                    #[cfg(feature = "pico-ble-security")]
                    {
                        let raw = conn.raw();
                        info!(
                            "BLE peer bonded={} security_level={:?}",
                            raw.is_bonded_peer(),
                            raw.security_level()
                        );
                        if let Err(error) = raw.set_bondable(admission.permits_new_bond()) {
                            warn!("failed to mark BLE connection bondable: {:?}", error);
                        }
                    }
                    #[cfg(feature = "pico-ble-security")]
                    if !admission.permits_peer(conn.raw().is_bonded_peer()) {
                        conn.raw().disconnect();
                        drop(conn);
                        embassy_time::Timer::after_millis(30).await;
                        continue;
                    }
                    let mut runtime = MultiBleRuntime;
                    let _ = gatt_events(
                        &host,
                        &server,
                        &conn,
                        &mut fido,
                        &mut control,
                        &mut runtime,
                        &mut bond_store,
                        #[cfg(feature = "pico-ble-security")]
                        admission,
                    )
                    .await;


                    while !fido.settle_disconnected_backend() {
                        embassy_time::Timer::after_millis(100).await;
                    }
                }
                Err(_) => {
                    warn!("multi-transport BLE advertise error");
                    embassy_time::Timer::after_secs(1).await;
                }
            }
        }
    })
    .await;
    loop {
        core::hint::spin_loop();
    }
}
