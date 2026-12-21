//! Synchronous multipart Netlink dumps for the Linux backend.
//!
//! The socket is created with the backend in its network namespace and is
//! serialized by its owner. It is not shared with the event subscription.

use std::io;

use net_lattice_core::{Error, PlatformErrorCode, Result};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;

pub(crate) struct DumpSocket {
    socket: Socket,
    sequence: u32,
    request_bytes: Vec<u8>,
    datagram: Vec<u8>,
}

fn io_error(err: io::Error) -> Error {
    Error::Platform(PlatformErrorCode::Linux(err.raw_os_error().unwrap_or(0)))
}

fn malformed() -> Error {
    Error::Platform(PlatformErrorCode::Linux(0))
}

fn retry<T>(mut operation: impl FnMut() -> io::Result<T>) -> Result<T> {
    loop {
        match operation() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map_err(io_error),
        }
    }
}

impl DumpSocket {
    pub(crate) fn open() -> Result<Self> {
        let socket = retry(|| Socket::new(NETLINK_ROUTE))?;
        retry(|| socket.connect(&SocketAddr::new(0, 0)))?;
        Ok(Self {
            socket,
            sequence: 0,
            request_bytes: Vec::new(),
            datagram: Vec::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn dump(
        &mut self,
        request: RouteNetlinkMessage,
    ) -> Result<Vec<RouteNetlinkMessage>> {
        let mut messages = Vec::new();
        self.dump_each(request, |message| messages.push(message))?;
        Ok(messages)
    }

    pub(crate) fn dump_each(
        &mut self,
        request: RouteNetlinkMessage,
        visit: impl FnMut(RouteNetlinkMessage),
    ) -> Result<()> {
        self.exchange(request, NLM_F_DUMP, false, visit)
    }

    /// Sends one change and waits for its matching kernel acknowledgement.
    pub(crate) fn change(&mut self, request: RouteNetlinkMessage, flags: u16) -> Result<()> {
        self.exchange(request, NLM_F_ACK | flags, true, |_| {})
    }

    fn exchange(
        &mut self,
        request: RouteNetlinkMessage,
        flags: u16,
        expect_ack: bool,
        mut visit: impl FnMut(RouteNetlinkMessage),
    ) -> Result<()> {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(request));
        packet.finalize();
        self.request_bytes.clear();
        self.request_bytes.resize(packet.buffer_len(), 0);
        packet.serialize(&mut self.request_bytes);
        if retry(|| self.socket.send(&self.request_bytes, 0))? != self.request_bytes.len() {
            return Err(malformed());
        }
        let mut interrupted = false;
        loop {
            let datagram = &mut self.datagram;
            datagram.clear();
            let (size, _) = retry(|| {
                self.socket
                    .recv_from(datagram, libc::MSG_PEEK | libc::MSG_TRUNC)
            })?;
            datagram.clear();
            datagram.reserve(size);
            let (read, from) = retry(|| self.socket.recv_from(datagram, libc::MSG_TRUNC))?;
            if read > datagram.len() || read == 0 {
                return Err(malformed());
            }
            if from.port_number() != 0 {
                continue;
            }
            if decode(
                datagram,
                self.sequence,
                expect_ack,
                &mut interrupted,
                &mut visit,
            )? {
                return Ok(());
            }
        }
    }
}

fn decode(
    data: &[u8],
    sequence: u32,
    expect_ack: bool,
    interrupted: &mut bool,
    visit: &mut impl FnMut(RouteNetlinkMessage),
) -> Result<bool> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let buffer = NetlinkBuffer::new_checked(remaining).map_err(|_| malformed())?;
        let len = buffer.length() as usize;
        if len < 16 || len > remaining.len() {
            return Err(malformed());
        }
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&remaining[..len])
            .map_err(|_| malformed())?;
        if message.header.sequence_number == sequence {
            *interrupted |= message.header.flags & NLM_F_DUMP_INTR != 0;
            match message.payload {
                NetlinkPayload::InnerMessage(value) if !expect_ack => visit(value),
                NetlinkPayload::Done(done) => {
                    if expect_ack {
                        return Err(malformed());
                    }
                    if done.code != 0 {
                        return Err(Error::Platform(PlatformErrorCode::Linux(done.code)));
                    }
                    if *interrupted {
                        return Err(malformed());
                    }
                    return Ok(true);
                }
                NetlinkPayload::Error(error) => {
                    if let Some(code) = error.code {
                        return Err(Error::Platform(PlatformErrorCode::Linux(code.into())));
                    }
                    if expect_ack {
                        return Ok(true);
                    }
                }
                NetlinkPayload::Noop => {}
                _ => return Err(malformed()),
            }
        }
        // The last Netlink message need not carry trailing alignment padding.
        // Only require the padded boundary when another message follows.
        let aligned = len.checked_add(3).ok_or_else(malformed)? & !3;
        if aligned > remaining.len() {
            if len != remaining.len() {
                return Err(malformed());
            }
            break;
        }
        remaining = &remaining[aligned..];
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_core::{DoneMessage, ErrorMessage};
    use rtnetlink::packet_route::link::LinkMessage;

    fn encode(payload: NetlinkPayload<RouteNetlinkMessage>, sequence: u32, flags: u16) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.sequence_number = sequence;
        header.flags = flags;
        let mut message = NetlinkMessage::new(header, payload);
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        bytes
    }

    #[test]
    fn multipart_dump_skips_other_sequences_and_finishes_on_done() {
        let mut data = encode(
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(LinkMessage::default())),
            9,
            0,
        );
        data.extend(encode(
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(LinkMessage::default())),
            7,
            0,
        ));
        data.extend(encode(NetlinkPayload::Done(DoneMessage::default()), 7, 0));
        let mut messages = Vec::new();
        assert!(
            decode(&data, 7, false, &mut false, &mut |message| messages
                .push(message))
            .unwrap()
        );
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn interrupted_and_truncated_dumps_are_rejected() {
        let done = encode(
            NetlinkPayload::Done(DoneMessage::default()),
            7,
            NLM_F_DUMP_INTR,
        );
        assert!(decode(&done, 7, false, &mut false, &mut |_| {}).is_err());
        assert!(decode(&done[..done.len() - 1], 7, false, &mut false, &mut |_| {}).is_err());
    }

    #[test]
    fn changes_wait_for_matching_ack_and_preserve_kernel_errno() {
        let other = encode(NetlinkPayload::Error(ErrorMessage::default()), 8, 0);
        assert!(!decode(&other, 7, true, &mut false, &mut |_| {}).unwrap());
        let ack = encode(NetlinkPayload::Error(ErrorMessage::default()), 7, 0);
        assert!(decode(&ack, 7, true, &mut false, &mut |_| {}).unwrap());
        for errno in [libc::EPERM, libc::ENOENT, libc::EACCES] {
            let mut error = ErrorMessage::default();
            error.code = std::num::NonZeroI32::new(-errno);
            let nack = encode(NetlinkPayload::Error(error), 7, 0);
            assert!(
                matches!(decode(&nack, 7, true, &mut false, &mut |_| {}), Err(Error::Platform(PlatformErrorCode::Linux(code))) if code == -errno)
            );
        }
    }

    #[test]
    fn repeated_dumps_reuse_socket_buffers() {
        let mut socket = DumpSocket::open().expect("open route socket");
        socket
            .dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .unwrap();
        let request = socket.request_bytes.as_ptr();
        let capacity = socket.request_bytes.capacity();
        socket
            .dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .unwrap();
        assert_eq!(socket.request_bytes.as_ptr(), request);
        assert_eq!(socket.request_bytes.capacity(), capacity);
    }

    #[test]
    fn reads_real_loopback_link() {
        let mut socket = DumpSocket::open().expect("open route socket");
        let links = socket
            .dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .expect("dump links");
        assert!(links.iter().any(|message| matches!(message, RouteNetlinkMessage::NewLink(link) if link.attributes.iter().any(|attribute| matches!(attribute, rtnetlink::packet_route::link::LinkAttribute::IfName(name) if name == "lo")))));
    }
}
