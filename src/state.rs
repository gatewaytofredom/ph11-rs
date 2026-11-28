//! HTTP/1.1 connection state machine (exact port of h11._state).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    Idle,
    SendResponse,
    SendBody,
    Done,
    MustClose,
    Closed,
    MightSwitchProtocol,
    SwitchedProtocol,
    Error,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Idle => "IDLE",
            State::SendResponse => "SEND_RESPONSE",
            State::SendBody => "SEND_BODY",
            State::Done => "DONE",
            State::MustClose => "MUST_CLOSE",
            State::Closed => "CLOSED",
            State::MightSwitchProtocol => "MIGHT_SWITCH_PROTOCOL",
            State::SwitchedProtocol => "SWITCHED_PROTOCOL",
            State::Error => "ERROR",
        }
    }
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Client => "CLIENT",
            Role::Server => "SERVER",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Request,
    InformationalResponse,
    Response,
    Data,
    EndOfMessage,
    ConnectionClosed,
}

impl EventKind {
    pub fn class_name(self) -> &'static str {
        match self {
            EventKind::Request => "Request",
            EventKind::InformationalResponse => "InformationalResponse",
            EventKind::Response => "Response",
            EventKind::Data => "Data",
            EventKind::EndOfMessage => "EndOfMessage",
            EventKind::ConnectionClosed => "ConnectionClosed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchKind {
    Upgrade,
    Connect,
}

#[derive(Clone, Debug)]
pub struct ConnectionState {
    pub keep_alive: bool,
    pub pending_switch_upgrade: bool,
    pub pending_switch_connect: bool,
    pub client: State,
    pub server: State,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionState {
    pub fn new() -> Self {
        Self {
            keep_alive: true,
            pending_switch_upgrade: false,
            pending_switch_connect: false,
            client: State::Idle,
            server: State::Idle,
        }
    }

    #[inline]
    pub fn get(&self, role: Role) -> State {
        match role {
            Role::Client => self.client,
            Role::Server => self.server,
        }
    }

    #[inline]
    pub fn set(&mut self, role: Role, state: State) {
        match role {
            Role::Client => self.client = state,
            Role::Server => self.server = state,
        }
    }

    pub fn has_pending_switch_proposals(&self) -> bool {
        self.pending_switch_upgrade || self.pending_switch_connect
    }

    pub fn process_error(&mut self, role: Role) {
        self.set(role, State::Error);
        self.fire_state_triggered_transitions();
    }

    pub fn process_keep_alive_disabled(&mut self) {
        self.keep_alive = false;
        self.fire_state_triggered_transitions();
    }

    pub fn process_client_switch_proposal(&mut self, switch_kind: SwitchKind) {
        match switch_kind {
            SwitchKind::Upgrade => self.pending_switch_upgrade = true,
            SwitchKind::Connect => self.pending_switch_connect = true,
        }
        self.fire_state_triggered_transitions();
    }

    pub fn process_event(
        &mut self,
        role: Role,
        event_kind: EventKind,
        server_switch_event: Option<SwitchKind>,
    ) -> Result<(), String> {
        if let Some(sw) = server_switch_event {
            let has_prop = match sw {
                SwitchKind::Upgrade => self.pending_switch_upgrade,
                SwitchKind::Connect => self.pending_switch_connect,
            };
            if !has_prop {
                return Err(
                    "Received server _SWITCH_UPGRADE event without a pending proposal".to_string(),
                );
            }
        }
        if server_switch_event.is_none() && event_kind == EventKind::Response {
            self.pending_switch_upgrade = false;
            self.pending_switch_connect = false;
        }
        self.fire_event_triggered_transitions(role, event_kind, server_switch_event)?;
        if server_switch_event.is_none() && event_kind == EventKind::Request {
            self.fire_server_request_transition()?;
        }
        self.fire_state_triggered_transitions();
        Ok(())
    }

    fn fire_event_triggered_transitions(
        &mut self,
        role: Role,
        event_kind: EventKind,
        server_switch_event: Option<SwitchKind>,
    ) -> Result<(), String> {
        let state = self.get(role);
        let new_state = match (role, state, event_kind, server_switch_event) {
            // CLIENT
            (Role::Client, State::Idle, EventKind::Request, None) => State::SendBody,
            (Role::Client, State::Idle, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Client, State::SendBody, EventKind::Data, None) => State::SendBody,
            (Role::Client, State::SendBody, EventKind::EndOfMessage, None) => State::Done,
            (Role::Client, State::Done, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Client, State::MustClose, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Client, State::Closed, EventKind::ConnectionClosed, None) => State::Closed,

            // SERVER
            (Role::Server, State::Idle, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Server, State::Idle, EventKind::Response, None) => State::SendBody,
            (Role::Server, State::SendResponse, EventKind::InformationalResponse, None) => {
                State::SendResponse
            }
            (Role::Server, State::SendResponse, EventKind::Response, None) => State::SendBody,
            (
                Role::Server,
                State::SendResponse,
                EventKind::InformationalResponse,
                Some(SwitchKind::Upgrade),
            ) => State::SwitchedProtocol,
            (Role::Server, State::SendResponse, EventKind::Response, Some(SwitchKind::Connect)) => {
                State::SwitchedProtocol
            }
            (Role::Server, State::SendBody, EventKind::Data, None) => State::SendBody,
            (Role::Server, State::SendBody, EventKind::EndOfMessage, None) => State::Done,
            (Role::Server, State::Done, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Server, State::MustClose, EventKind::ConnectionClosed, None) => State::Closed,
            (Role::Server, State::Closed, EventKind::ConnectionClosed, None) => State::Closed,

            _ => {
                return Err(format!(
                    "can't handle event type {} when role={} and state={}",
                    event_kind.class_name(),
                    role.as_str(),
                    state.as_str()
                ));
            }
        };
        self.set(role, new_state);
        Ok(())
    }

    fn fire_server_request_transition(&mut self) -> Result<(), String> {
        if self.server == State::Idle {
            self.server = State::SendResponse;
            Ok(())
        } else {
            Err(format!(
                "can't handle event type Request when role=SERVER and state={}",
                self.server.as_str()
            ))
        }
    }

    fn fire_state_triggered_transitions(&mut self) {
        loop {
            let start = (self.client, self.server);

            if self.has_pending_switch_proposals() && self.client == State::Done {
                self.client = State::MightSwitchProtocol;
            }
            if !self.has_pending_switch_proposals() && self.client == State::MightSwitchProtocol {
                self.client = State::Done;
            }
            if !self.keep_alive {
                if self.client == State::Done {
                    self.client = State::MustClose;
                }
                if self.server == State::Done {
                    self.server = State::MustClose;
                }
            }

            match (self.client, self.server) {
                (State::MightSwitchProtocol, State::SwitchedProtocol) => {
                    self.client = State::SwitchedProtocol;
                }
                (State::Closed, State::Done)
                | (State::Closed, State::Idle)
                | (State::Error, State::Done) => {
                    self.server = State::MustClose;
                }
                (State::Done, State::Closed)
                | (State::Idle, State::Closed)
                | (State::Done, State::Error) => {
                    self.client = State::MustClose;
                }
                _ => {}
            }

            if (self.client, self.server) == start {
                return;
            }
        }
    }

    pub fn start_next_cycle(&mut self) -> Result<(), String> {
        if self.client != State::Done || self.server != State::Done {
            return Err(format!(
                "not in a reusable state. self.states={{CLIENT: {}, SERVER: {}}}",
                self.client.as_str(),
                self.server.as_str()
            ));
        }
        self.client = State::Idle;
        self.server = State::Idle;
        Ok(())
    }
}
