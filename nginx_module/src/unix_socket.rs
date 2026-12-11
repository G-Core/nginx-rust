use libc::{c_void, sockaddr_un};
use std::{
    borrow::Cow, cell::RefCell, collections::VecDeque, marker::PhantomPinned, mem::MaybeUninit,
    os::unix::ffi::OsStrExt, path::Path, pin::Pin, time::Duration, time::Instant,
};

use crate::log::ngx_log_error;
use crate::{
    bindings::{
        ngx_close_connection, ngx_connection_t, ngx_cycle, ngx_event_actions,
        ngx_event_connect_peer, ngx_event_t, ngx_exiting, ngx_handle_read_event,
        ngx_handle_write_event, ngx_log_t, ngx_peer_connection_t, ngx_quit, ngx_terminate,
        NGX_AGAIN, NGX_LOG_ERR, NGX_RS_WRITE_EVENT,
    },
    ngx_event_add_timer, ngx_event_del_timer, NgxStr, NGX_OK,
};

pub struct UnixSocket(Pin<Box<Inner>>);

/// Why a live connection went down, as reported through [`SocketEvent`].
#[derive(Copy, Clone, Debug)]
pub enum DisconnectReason {
    /// The peer closed the connection.
    Eof,
    /// `recv` failed, or the read event could not be re-armed.
    RecvError,
    /// Sending failed, or the write event could not be re-armed.
    SendError,
    /// The peer's handshake reply was rejected by `check_server_handshake`.
    HandshakeFailed,
}

/// Connection lifecycle and read activity. Delivered to the `on_event`
/// callback of [`UnixSocket::connect`] with no internal borrow held, so the
/// callback may call into the socket (e.g. resume requests that check
/// [`UnixSocket::disconnected`]); an event it triggers itself from inside the
/// callback is logged and dropped.
#[derive(Copy, Clone, Debug)]
pub enum SocketEvent {
    /// The handshake completed.
    Connected,
    /// A live connection (handshaking or connected) went down. Not reported
    /// for [`UnixSocket::stop`] or for failed reconnect attempts.
    Disconnected(DisconnectReason),
    /// One read event that delivered data to `read_event` finished.
    /// `duration` covers the whole event — every chunk read until `EAGAIN`,
    /// and whatever `read_event` ran inline for them.
    ReadDone { duration: Duration },
}

enum State {
    Connected {
        conn: *mut ngx_connection_t,
        buffers: WriteBuffers,
    },
    WaitServerHandshake {
        conn: *mut ngx_connection_t,
        buffers: WriteBuffers,
    },
    Disconnected {
        event: Box<ngx_event_t>,
        reconnect_timeout: usize,
    },
}

struct Inner {
    state: RefCell<State>,
    on_read: Box<RefCell<ReadFn>>,
    check_handshake: Box<RefCell<ValidateFn>>,
    after_handshake: Box<RefCell<dyn FnMut() -> Vec<u8> + 'static>>,
    on_event: Box<RefCell<dyn FnMut(SocketEvent) + 'static>>,
    handshake_msg: Vec<u8>,
    path: String,
    name: Cow<'static, [u8]>,
    dummy_log: Box<ngx_log_t>,
    _phantom: PhantomPinned,
}

type ReadFn = dyn FnMut(&[u8]) -> Vec<u8>;
type ValidateFn = dyn FnMut(&[u8]) -> anyhow::Result<()>;

#[derive(Default)]
struct WriteBuffers {
    buffers: VecDeque<WriteBuffer>,
}

struct WriteBuffer {
    data: Box<[u8]>,
    start: u32,
    end: u32,
}

const MIN_TIMEOUT_MS: usize = 1;
const TIMEOUT_MS: usize = 255;

fn log_borrow_mut_error(context: &str, error: std::cell::BorrowMutError) {
    if let Ok(err_msg) = std::ffi::CString::new(format!("{}: {}", context, error)) {
        unsafe { ngx_log_error(NGX_LOG_ERR as usize, (*ngx_cycle).log, 0, &err_msg) };
    }
}

impl UnixSocket {
    pub fn connect(
        path: String,
        name: Cow<'static, [u8]>,
        read_event: impl FnMut(&[u8]) -> Vec<u8> + 'static,
        handshake_msg: Vec<u8>,
        check_server_handshake: impl FnMut(&[u8]) -> anyhow::Result<()> + 'static,
        after_handshake: impl FnMut() -> Vec<u8> + 'static,
        on_event: impl FnMut(SocketEvent) + 'static,
    ) -> Self {
        let mut dummy_log: Box<ngx_log_t> =
            Box::new(unsafe { MaybeUninit::zeroed().assume_init() });
        dummy_log.writer = Some(dummy_log_fn);
        let state = match State::try_connect(&path, &name, &mut *dummy_log) {
            Some(conn) => {
                let mut buffers = WriteBuffers::default();
                buffers.push(&handshake_msg);
                match unsafe { buffers.send(conn) } {
                    Ok(()) => State::WaitServerHandshake { conn, buffers },
                    Err(_) => unsafe {
                        let mut ev: Box<ngx_event_t> =
                            Box::new(MaybeUninit::zeroed().assume_init());
                        ev.handler = Some(on_reconnect_timeout);
                        ev.log = (*ngx_cycle).log;
                        if (*ev).timer_set() == 0
                            && ngx_quit == 0
                            && ngx_exiting == 0
                            && ngx_terminate == 0
                        {
                            ngx_event_add_timer(&mut *ev, MIN_TIMEOUT_MS);
                        }
                        State::Disconnected {
                            event: ev,
                            reconnect_timeout: MIN_TIMEOUT_MS,
                        }
                    },
                }
            }
            None => unsafe {
                let mut ev: Box<ngx_event_t> = Box::new(MaybeUninit::zeroed().assume_init());
                ev.handler = Some(on_reconnect_timeout);
                ev.log = (*ngx_cycle).log;
                if (*ev).timer_set() == 0 && ngx_quit == 0 && ngx_exiting == 0 && ngx_terminate == 0
                {
                    ngx_event_add_timer(&mut *ev, MIN_TIMEOUT_MS);
                }
                State::Disconnected {
                    event: ev,
                    reconnect_timeout: MIN_TIMEOUT_MS,
                }
            },
        };

        let inner = Inner {
            state: RefCell::new(state),
            on_read: Box::new(RefCell::new(read_event)),
            check_handshake: Box::new(RefCell::new(check_server_handshake)),
            after_handshake: Box::new(RefCell::new(after_handshake)),
            on_event: Box::new(RefCell::new(on_event)),
            handshake_msg,
            path,
            name,
            dummy_log,
            _phantom: PhantomPinned,
        };

        let inner = Box::pin(inner);
        match inner.state.try_borrow_mut() {
            Ok(mut state) => match &mut *state {
                State::WaitServerHandshake { conn, .. } => unsafe {
                    (**conn).data = (&*inner as *const Inner as *mut Inner).cast();
                    (*(**conn).write).handler = Some(on_write);
                    (*(**conn).read).handler = Some(on_read);
                },
                State::Connected { conn, .. } => unsafe {
                    (**conn).data = (&*inner as *const Inner as *mut Inner).cast();
                    (*(**conn).write).handler = Some(on_write);
                    (*(**conn).read).handler = Some(on_read);
                },
                State::Disconnected { event, .. } => {
                    event.data = (&*inner as *const Inner as *mut Inner).cast();
                    match inner.after_handshake.try_borrow_mut() {
                        Ok(mut after_handshake) => {
                            (after_handshake)(); // discard send data, it is disconnected
                        }
                        Err(error) => {
                            log_borrow_mut_error("connect: after_handshake borrow", error);
                        }
                    }
                }
            },
            Err(error) => {
                log_borrow_mut_error("connect: state borrow", error);
            }
        }

        Self(inner)
    }

    pub fn disconnected(&self) -> bool {
        match self.0.state.try_borrow_mut() {
            Ok(state) => matches!(&*state, State::Disconnected { .. }),
            Err(error) => {
                log_borrow_mut_error("disconnected: state borrow", error);
                false
            }
        }
    }

    /// Bytes queued for the peer and not yet accepted by the kernel.
    pub fn pending_write_bytes(&self) -> usize {
        match self.0.state.try_borrow() {
            Ok(state) => match &*state {
                State::Connected { buffers, .. } | State::WaitServerHandshake { buffers, .. } => {
                    buffers.pending_bytes()
                }
                State::Disconnected { .. } => 0,
            },
            Err(_) => 0,
        }
    }

    /// Drop the connection and reconnect, e.g. after the caller found the
    /// inbound stream unrecoverable. Unlike [`UnixSocket::stop`], which is
    /// final, this schedules a reconnect. No [`SocketEvent`] is reported: the
    /// caller knows why it gave up on the connection.
    pub fn reconnect(&self) {
        unsafe {
            self.0.reset("reconnect: state borrow");
        }
    }

    /// Drop the connection for good: no reconnect is scheduled. For shutdown.
    pub fn stop(&self) {
        unsafe {
            // create a dummy event, but don't schedule it
            let mut dummy_ev: Box<ngx_event_t> = Box::new(MaybeUninit::zeroed().assume_init());
            dummy_ev.handler = None;
            dummy_ev.log = (*ngx_cycle).log;
            match self.0.state.try_borrow_mut() {
                Ok(mut state) => {
                    *state = State::Disconnected {
                        event: dummy_ev,
                        reconnect_timeout: MIN_TIMEOUT_MS,
                    };
                }
                Err(error) => {
                    log_borrow_mut_error("stop: state borrow", error);
                }
            }
        }
    }
}

impl State {
    fn try_connect(path: &str, name: &[u8], log: *mut ngx_log_t) -> Option<*mut ngx_connection_t> {
        let mut sockaddr = sockaddr_un {
            sun_family: libc::AF_UNIX as libc::sa_family_t,
            sun_path: [0; 108],
        };

        let path = Path::new(path);

        let mut len = path.as_os_str().len();
        if len > sockaddr.sun_path.len() {
            len = sockaddr.sun_path.len();
            // TODO: report warning
        }

        unsafe {
            std::ptr::copy_nonoverlapping(
                path.as_os_str().as_bytes().as_ptr(),
                sockaddr.sun_path.as_mut_ptr().cast(),
                len,
            )
        };

        let mut name = NgxStr::from(name);

        let mut pc = ngx_peer_connection_t {
            connection: std::ptr::null_mut(),
            sockaddr: ((&mut sockaddr) as *mut sockaddr_un).cast(),
            socklen: std::mem::size_of_val(&sockaddr) as u32,
            name: name.as_mut_ptr(),
            tries: 0,
            start_time: 0,
            get: Some(empty_get),
            free: Some(on_free),
            notify: None,
            data: std::ptr::null_mut(),
            set_session: None,
            save_session: None,
            local: std::ptr::null_mut(),
            type_: 0,
            rcvbuf: 0,
            log,
            hint: std::ptr::null_mut(),
            sid: std::ptr::null_mut(),
            // Everything else, including the storage bindgen generates for
            // the bitfields and padding (its field names differ between
            // bindgen versions), is zeroed.
            ..unsafe { std::mem::zeroed() }
        };

        let result = unsafe { ngx_event_connect_peer(&mut pc) };

        if result != NGX_OK as isize && result != NGX_AGAIN as isize {
            None
        } else {
            let conn = pc.connection;
            if conn.is_null() {
                None
            } else {
                Some(conn)
            }
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        match self {
            Self::WaitServerHandshake { conn, .. } => unsafe {
                if !(*conn).is_null() && (**conn).destroyed() == 0 {
                    (**conn).data = std::ptr::null_mut();
                    ngx_close_connection(*conn);
                }
            },
            Self::Connected { conn, .. } => unsafe {
                if !(*conn).is_null() && (**conn).destroyed() == 0 {
                    (**conn).data = std::ptr::null_mut();
                    ngx_close_connection(*conn);
                }
            },
            Self::Disconnected { event, .. } => unsafe {
                if event.timer_set() != 0 {
                    ngx_event_del_timer(event.as_mut());
                }
            },
        }
    }
}

unsafe fn conn_data(conn: *mut ngx_connection_t) -> *const Inner {
    (*conn).data.cast()
}

pub struct Disconnected;

impl UnixSocket {
    pub fn write(&self, buf: &[u8]) -> anyhow::Result<()> {
        self.0.write(buf)
    }
}

impl Inner {
    fn write(&self, buf: &[u8]) -> anyhow::Result<()> {
        match self.state.try_borrow_mut() {
            Ok(mut state) => match &mut *state {
                State::Connected {
                    conn,
                    ref mut buffers,
                } => {
                    buffers.push(buf);
                    unsafe {
                        buffers
                            .send(*conn)
                            .map_err(|_| anyhow::anyhow!("Disconnected"))
                    }
                }
                State::WaitServerHandshake {
                    conn,
                    ref mut buffers,
                } => {
                    buffers.push(buf);
                    unsafe {
                        buffers
                            .send(*conn)
                            .map_err(|_| anyhow::anyhow!("Disconnected"))
                    }
                }
                State::Disconnected { .. } => Err(anyhow::anyhow!("Disconnected")),
            },
            Err(error) => {
                log_borrow_mut_error("write: state borrow", error);
                Err(anyhow::anyhow!("Borrow error"))
            }
        }
    }

    // Unsafe - self should come from a Pinned address
    unsafe fn send(&self) {
        // Use try_borrow_mut to avoid panic on re-entrant calls
        let mut state = match self.state.try_borrow_mut() {
            Ok(state) => state,
            Err(error) => {
                if let Ok(err_msg) = std::ffi::CString::new(format!("send: {}", error)) {
                    ngx_log_error(NGX_LOG_ERR as usize, (*ngx_cycle).log, 0, &err_msg);
                }
                return;
            } // Already borrowed, skip this send attempt
        };

        let failed = match &mut *state {
            State::Connected { conn, buffers } => buffers.send(*conn).is_err(),
            _ => false,
        };
        drop(state);
        if failed {
            self.disconnect(DisconnectReason::SendError, "send: state borrow");
        }
    }

    /// Whether `conn` is still the connection this socket is using. Every
    /// reconnect goes through a timer, so within one event handler a closed
    /// connection is never replaced by a new one under the same pointer.
    fn owns(&self, conn: *mut ngx_connection_t) -> bool {
        match self.state.try_borrow() {
            Ok(state) => match &*state {
                State::WaitServerHandshake { conn: own, .. }
                | State::Connected { conn: own, .. } => *own == conn,
                State::Disconnected { .. } => false,
            },
            Err(_) => false,
        }
    }

    fn notify(&self, event: SocketEvent) {
        match self.on_event.try_borrow_mut() {
            Ok(mut on_event) => (on_event)(event),
            Err(error) => log_borrow_mut_error("notify: on_event borrow", error),
        }
    }

    /// Drop the connection and schedule a reconnect, reporting `reason` if the
    /// connection was live. The event goes out after the state borrow is
    /// released.
    // Unsafe - self should come from a Pinned address
    unsafe fn disconnect(&self, reason: DisconnectReason, context: &str) {
        if self.reset(context) {
            self.notify(SocketEvent::Disconnected(reason));
        }
    }

    /// Drop the connection, if any, and schedule a reconnect. Returns whether
    /// the connection was live.
    // Unsafe - self should come from a Pinned address
    unsafe fn reset(&self, context: &str) -> bool {
        match self.state.try_borrow_mut() {
            Ok(mut state) => {
                let was_live = !matches!(&*state, State::Disconnected { .. });
                *state = State::Disconnected {
                    event: self.create_and_schedule_reconnect(),
                    reconnect_timeout: MIN_TIMEOUT_MS,
                };
                was_live
            }
            Err(error) => {
                log_borrow_mut_error(context, error);
                false
            }
        }
    }

    // Unsafe - self should come from a Pined address
    unsafe fn create_and_schedule_reconnect(&self) -> Box<ngx_event_t> {
        let mut ev: Box<ngx_event_t> = Box::new(MaybeUninit::zeroed().assume_init());
        ev.handler = Some(on_reconnect_timeout);
        ev.log = (*ngx_cycle).log;
        ev.data = (self as *const Self as *mut Self).cast();

        if (*ev).timer_set() == 0 && ngx_quit == 0 && ngx_exiting == 0 && ngx_terminate == 0 {
            ngx_event_add_timer(&mut *ev, MIN_TIMEOUT_MS);
        }

        ev
    }
}

impl WriteBuffers {
    fn pending_bytes(&self) -> usize {
        self.buffers
            .iter()
            .map(|buf| (buf.end - buf.start) as usize)
            .sum()
    }

    fn push(&mut self, data: &[u8]) {
        let mut data = data;
        if let Some(buf) = self.buffers.back_mut() {
            data = buf.push(data);
        }
        while !data.is_empty() {
            let mut buf = WriteBuffer::new();
            data = buf.push(data);
            self.buffers.push_back(buf);
        }
    }

    unsafe fn send(&mut self, conn: *mut ngx_connection_t) -> Result<(), Disconnected> {
        if let Some(send) = (*conn).send {
            while let Some(first) = self.buffers.front_mut() {
                if first.start == first.end {
                    break; // buffer empty
                }
                match first.send(conn, send) {
                    BufferSendResult::Ok => {}
                    BufferSendResult::EndOfStream => {
                        return Err(Disconnected);
                    }
                    BufferSendResult::Again => {
                        if (*(*conn).write).timer_set() == 0
                            && ngx_quit == 0
                            && ngx_exiting == 0
                            && ngx_terminate == 0
                        {
                            ngx_event_add_timer((*conn).write, TIMEOUT_MS);
                        }
                        if ngx_handle_write_event((*conn).write, 0) != NGX_OK as isize {
                            return Err(Disconnected);
                        }
                        return Ok(());
                    }
                    BufferSendResult::Error => return Err(Disconnected),
                }
                /*if first.start == first.end {
                    first.start = 0;
                    first.end = 0; // reuse the space in this buffer
                    break; // buffer empty
                }*/
                if first.start as usize == first.data.len() {
                    self.buffers.pop_front();
                }
            }
            if (*(*conn).write).active() != 0 {
                if let Some(del) = ngx_event_actions.del {
                    del((*conn).write, NGX_RS_WRITE_EVENT as isize, 0);
                }
            }
        }
        Ok(())
    }
}

enum BufferSendResult {
    Ok,
    EndOfStream,
    Again,
    Error,
}

impl WriteBuffer {
    fn new() -> Self {
        let data = vec![0; 16384];
        Self {
            data: data.into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    fn push<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        if (self.end as usize) < self.data.len() {
            let available = self.data.len() - self.end as usize;
            let to_copy = available.min(data.len());
            let next_end = self.end as usize + to_copy;
            self.data[self.end as usize..next_end].copy_from_slice(&data[..to_copy]);
            self.end = next_end as u32;
            &data[to_copy..]
        } else {
            data
        }
    }

    unsafe fn send(
        &mut self,
        conn: *mut ngx_connection_t,
        send_fn: unsafe extern "C" fn(*mut ngx_connection_t, *mut u8, usize) -> isize,
    ) -> BufferSendResult {
        let sendable = &self.data[self.start as usize..self.end as usize];
        if !sendable.is_empty() {
            let result = send_fn(conn, sendable.as_ptr().cast_mut(), sendable.len());
            if result > 0 {
                self.start += result as u32;
                BufferSendResult::Ok
            } else if result == 0 {
                BufferSendResult::EndOfStream
            } else if result == NGX_AGAIN as isize {
                BufferSendResult::Again
            } else {
                BufferSendResult::Error
            }
        } else {
            BufferSendResult::Ok
        }
    }
}

unsafe extern "C" fn empty_get(_pc: *mut ngx_peer_connection_t, _data: *mut c_void) -> isize {
    NGX_OK as isize
}

unsafe extern "C" fn on_free(_pc: *mut ngx_peer_connection_t, _data: *mut c_void, _state: usize) {}

unsafe extern "C" fn on_write(wev: *mut ngx_event_t) {
    let conn = &mut *((*wev).data as *mut ngx_connection_t);
    if conn.destroyed() != 0 {
        return;
    }

    // The write timer (armed on EAGAIN) is only a retry tick, not a deadline:
    // a peer that is slow to drain is not a dead one. Clear the flag and try
    // again. nginx never clears `timedout` itself, so returning early here
    // left it set for good, and every later writability event was ignored —
    // queued bytes then went out only when an unrelated `write()` came along.
    if (*wev).timedout() != 0 {
        (*wev).set_timedout(0);
    }

    if (*wev).timer_set() != 0 {
        ngx_event_del_timer(wev);
    }

    let conn_data = conn_data(conn);
    if !conn_data.is_null() {
        (*conn_data).send();
    }
}

unsafe extern "C" fn on_read(rev: *mut ngx_event_t) {
    let conn = &mut *((*rev).data as *mut ngx_connection_t);
    if conn.destroyed() != 0 {
        return;
    }

    if (*rev).timedout() != 0 {
        conn.set_timedout(1);
        return;
    }

    if (*rev).timer_set() != 0 {
        ngx_event_del_timer(rev);
    }

    let data = conn_data(conn);
    if !data.is_null() {
        if let Some(recv) = conn.recv {
            let started = Instant::now();
            let mut delivered = false;
            let mut buf = [0; 16384];
            let conn_ptr: *mut ngx_connection_t = conn;
            loop {
                // A failed handshake, a write error or a callback (e.g. the
                // daemon proxy reconnecting on a decode error) may have closed
                // this connection. Its slot goes back to nginx's free list and
                // the requests resumed by the `Disconnected` notification can
                // take it for an upstream connection, so never touch it again.
                if !(*data).owns(conn_ptr) {
                    break;
                }
                let result = recv(conn_ptr, buf.as_mut_ptr(), buf.len());
                if result > 0 {
                    let mut handshake_done = false;
                    let mut handshake_failed = false;
                    let mut is_connected = false;
                    {
                        let mut state = match (*data).state.try_borrow_mut() {
                            Ok(state) => state,
                            Err(error) => {
                                log_borrow_mut_error("on_read: state borrow", error);
                                break;
                            }
                        };

                        match &mut *state {
                            State::WaitServerHandshake { conn, buffers } => {
                                let handshake_result =
                                    match (*data).check_handshake.try_borrow_mut() {
                                        Ok(mut check_handshake) => {
                                            (check_handshake)(&buf[..result as usize])
                                        }
                                        Err(error) => {
                                            log_borrow_mut_error(
                                                "on_read: check_handshake borrow",
                                                error,
                                            );
                                            Err(anyhow::anyhow!("Borrow error"))
                                        }
                                    };

                                match handshake_result {
                                    Ok(_) => {
                                        let new_conn = *conn;
                                        *conn = std::ptr::null_mut();
                                        handshake_done = true;
                                        *state = State::Connected {
                                            conn: new_conn,
                                            buffers: std::mem::take(buffers),
                                        }
                                    }
                                    Err(_) => {
                                        handshake_failed = true;
                                        *state = State::Disconnected {
                                            event: (*data).create_and_schedule_reconnect(),
                                            reconnect_timeout: MIN_TIMEOUT_MS,
                                        }
                                    }
                                }
                            }
                            State::Connected { .. } => {
                                is_connected = true;
                            }

                            State::Disconnected { .. } => {}
                        }
                    } // state not borrowed here any more
                    if handshake_failed {
                        (*data)
                            .notify(SocketEvent::Disconnected(DisconnectReason::HandshakeFailed));
                    }
                    if handshake_done {
                        (*data).notify(SocketEvent::Connected);
                        let back_data = match (*data).after_handshake.try_borrow_mut() {
                            Ok(mut after_handshake) => (after_handshake)(),
                            Err(error) => {
                                log_borrow_mut_error("on_read: after_handshake borrow", error);
                                Vec::new()
                            }
                        };
                        if !back_data.is_empty() && (*data).write(&back_data).is_err() {
                            (*data).disconnect(
                                DisconnectReason::SendError,
                                "on_read: state borrow (after_handshake)",
                            );
                        }
                    }
                    if is_connected {
                        delivered = true;
                        let back_data = match (*data).on_read.try_borrow_mut() {
                            Ok(mut on_read) => (on_read)(&buf[..result as usize]),
                            Err(error) => {
                                log_borrow_mut_error("on_read: on_read borrow", error);
                                Vec::new()
                            }
                        };

                        if !back_data.is_empty() && (*data).write(&back_data).is_err() {
                            (*data).disconnect(
                                DisconnectReason::SendError,
                                "on_read: state borrow (on_read)",
                            );
                        }
                    }
                } else if result == 0 {
                    // error, signal connection close
                    (*data).disconnect(DisconnectReason::Eof, "on_read: state borrow (result=0)");
                    break;
                } else if result == NGX_AGAIN as isize {
                    if ngx_handle_read_event((*conn_ptr).read, 0) != NGX_OK as isize {
                        (*data).disconnect(
                            DisconnectReason::RecvError,
                            "on_read: state borrow (NGX_AGAIN)",
                        );
                    }
                    break;
                } else {
                    // error, retry reconnect
                    (*data)
                        .disconnect(DisconnectReason::RecvError, "on_read: state borrow (error)");
                    break;
                }
            }
            if delivered {
                (*data).notify(SocketEvent::ReadDone {
                    duration: started.elapsed(),
                });
            }
        }
    }
}

unsafe extern "C" fn on_reconnect_timeout(ev: *mut ngx_event_t) {
    // Add null pointer checks
    if ev.is_null() {
        return;
    }

    let data = (*ev).data as *const Inner;
    if data.is_null() {
        return;
    }

    let data = &*data;

    // Use try_borrow_mut to avoid panic if already borrowed
    let mut state = match data.state.try_borrow_mut() {
        Ok(state) => state,
        Err(error) => {
            log_borrow_mut_error("on_reconnect_timeout: state borrow", error);
            // State is already borrowed, schedule retry
            if (*ev).timer_set() == 0 && ngx_quit == 0 && ngx_exiting == 0 && ngx_terminate == 0 {
                ngx_event_add_timer(ev, MIN_TIMEOUT_MS);
            }
            return;
        }
    };

    if let State::Disconnected {
        reconnect_timeout, ..
    } = &mut *state
    {
        if *reconnect_timeout < TIMEOUT_MS {
            *reconnect_timeout = (*reconnect_timeout) * 2;
        }

        if let Some(conn) = State::try_connect(
            &data.path,
            &data.name,
            &*data.dummy_log as *const ngx_log_t as *mut ngx_log_t,
        ) {
            (*conn).data = (*ev).data;
            (*(*conn).write).handler = Some(on_write);
            (*(*conn).read).handler = Some(on_read);

            let mut buffers = WriteBuffers::default();
            buffers.push(&data.handshake_msg);
            *state = match buffers.send(conn) {
                Ok(()) => State::WaitServerHandshake { conn, buffers },
                Err(_) => {
                    let mut new_ev: Box<ngx_event_t> =
                        Box::new(MaybeUninit::zeroed().assume_init());
                    new_ev.handler = Some(on_reconnect_timeout);
                    new_ev.log = (*ngx_cycle).log;
                    new_ev.data = (*ev).data;

                    if (*new_ev).timer_set() == 0
                        && ngx_quit == 0
                        && ngx_exiting == 0
                        && ngx_terminate == 0
                    {
                        ngx_event_add_timer(&mut *new_ev, *reconnect_timeout);
                    }

                    State::Disconnected {
                        event: new_ev,
                        reconnect_timeout: *reconnect_timeout,
                    }
                }
            };
        } else if (*ev).timer_set() == 0 && ngx_quit == 0 && ngx_exiting == 0 && ngx_terminate == 0
        {
            (*ev).handler = Some(on_reconnect_timeout);
            ngx_event_add_timer(ev, *reconnect_timeout);
        }
    }
}

unsafe extern "C" fn dummy_log_fn(_log: *mut ngx_log_t, _level: usize, _buf: *mut u8, _len: usize) {
}
