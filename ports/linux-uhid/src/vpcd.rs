// SPDX-License-Identifier: AGPL-3.0-only


use manekey::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CAPACITY: usize = 16 * 1024 + 32;
const READ_DEADLINE: Duration = Duration::from_secs(130);
const ATR: &[u8] = &[
    0x3b, 0x87, 0x80, 0x01, b'M', b'a', b'n', b'e', b'K', b'e', b'y', 0x76,
];

fn send(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let length = u16::try_from(data.len()).map_err(|_| io::Error::other("response too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(data)
}

fn response(reply: ApduReply<'_>) -> io::Result<Zeroizing<Vec<u8>>> {
    if reply.data.len() > CAPACITY {
        return Err(io::Error::other("APDU response exceeds capacity"));
    }
    let mut bytes = Zeroizing::new(reply.data.to_vec());
    bytes.extend_from_slice(&reply.status_word.to_be_bytes());
    Ok(bytes)
}


pub fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    if !address.ip().is_loopback() {
        return Err(io::Error::other("vpcd requires a loopback address"));
    }
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_millis(50)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

pub fn serve<A: ApduHandler<()>>(address: SocketAddr, app: A) -> io::Result<()> {
    serve_connected(connect(address)?, app)
}

pub fn serve_connected<A: ApduHandler<()>>(mut stream: TcpStream, mut app: A) -> io::Result<()> {
    let mut powered = false;
    let result = (|| {
        loop {
            let mut header = [0; 2];
            match read_frame_part(&mut stream, &mut header, &mut app) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            let length = usize::from(u16::from_be_bytes(header));
            if length == 0 || length > CAPACITY {
                return Err(io::Error::other("invalid vpcd frame length"));
            }
            let mut request = Zeroizing::new(vec![0; length]);
            read_frame_part(&mut stream, &mut request, &mut app)?;
            if length == 1 {
                match request[0] {
                    0 => {
                        app.disconnect(&mut ());
                        powered = false;
                    }
                    1 | 2 => {
                        app.disconnect(&mut ());
                        powered = true;
                    }
                    4 => send(&mut stream, ATR)?,
                    _ => return Err(io::Error::other("unknown vpcd control")),
                }
                continue;
            }
            if !powered {
                send(&mut stream, &[0x69, 0x85])?;
                continue;
            }
            let deadline = Instant::now() + Duration::from_secs(120);
            let response = match app.handle_apdu(&mut (), &request) {
                ApduOutcome::Ignored => Zeroizing::new(vec![0x6d, 0]),
                ApduOutcome::Reply(reply) => response(reply)?,
                ApduOutcome::Deferred => loop {
                    if Instant::now() >= deadline {
                        return Err(io::Error::other("APDU deadline exceeded"));
                    }
                    if let Some(reply) = app.poll_deferred(&mut ()) {
                        break response(reply)?;
                    }
                    match stream.peek(&mut [0]) {
                        Ok(0) => return Ok(()),
                        Ok(_) => thread::sleep(Duration::from_millis(1)),
                        Err(error) if retryable_read(&error) => {}
                        Err(error) => return Err(error),
                    }
                },
            };
            send(&mut stream, &response)?;
            app.response_consumed(&mut ());
        }
    })();
    app.disconnect(&mut ());
    result
}

fn read_frame_part<A: ApduHandler<()>>(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    app: &mut A,
) -> io::Result<()> {
    let deadline = Instant::now() + READ_DEADLINE;
    while !buffer.is_empty() {
        app.poll_cancel(&mut ());
        match stream.read(buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(length) => buffer = &mut buffer[length..],
            Err(error) if retryable_read(&error) => {}
            Err(error) => return Err(error),
        }
        if !buffer.is_empty() && Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    Ok(())
}

fn retryable_read(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}
