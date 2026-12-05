//! Streaming JSON tokenizer: fed chunks as they arrive, emits events with their depth
//! and object key, so 50+ KB API responses never need to sit in memory.

pub const MAX_DEPTH: usize = 16;
pub const MAX_TOKEN: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Container {
    Object,
    Array,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Value<'a> {
    String(&'a [u8]),
    Number(&'a [u8]),
    Bool(bool),
    Null,
    /// A string or number longer than `MAX_TOKEN`; its content is dropped.
    TooLong,
}

/// `depth` counts the containers enclosing the event; `key` is the object key the
/// value or container sits under (empty inside arrays).
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Begin {
        depth: usize,
        key: &'a [u8],
        container: Container,
    },
    End {
        depth: usize,
        container: Container,
    },
    Value {
        depth: usize,
        key: &'a [u8],
        value: Value<'a>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum JsonError {
    Syntax,
    TooDeep,
    Incomplete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Value,
    ValueOrEnd,
    KeyOrEnd,
    Key,
    Colon,
    AfterValue,
    String { key: bool },
    Escape { key: bool },
    Unicode { key: bool, digits: u8, code: u32 },
    Number,
    Literal,
    Done,
}

pub struct Parser {
    state: State,
    stack: [Container; MAX_DEPTH],
    depth: usize,
    keys: [[u8; MAX_TOKEN]; MAX_DEPTH],
    key_lens: [usize; MAX_DEPTH],
    token: [u8; MAX_TOKEN],
    token_len: usize,
    token_overflow: bool,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

fn hex_digit(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

impl Parser {
    pub const fn new() -> Self {
        Parser {
            state: State::Value,
            stack: [Container::Array; MAX_DEPTH],
            depth: 0,
            keys: [[0; MAX_TOKEN]; MAX_DEPTH],
            key_lens: [0; MAX_DEPTH],
            token: [0; MAX_TOKEN],
            token_len: 0,
            token_overflow: false,
        }
    }

    fn push_token(&mut self, b: u8) {
        if self.token_len < MAX_TOKEN {
            self.token[self.token_len] = b;
            self.token_len += 1;
        } else {
            self.token_overflow = true;
        }
    }

    fn push_char(&mut self, code: u32) {
        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut utf8 = [0u8; 4];
        for &b in c.encode_utf8(&mut utf8).as_bytes() {
            self.push_token(b);
        }
    }

    fn start_token(&mut self) {
        self.token_len = 0;
        self.token_overflow = false;
    }

    fn current_key(&self) -> &[u8] {
        if self.depth > 0 && self.stack[self.depth - 1] == Container::Object {
            &self.keys[self.depth - 1][..self.key_lens[self.depth - 1]]
        } else {
            b""
        }
    }

    fn after_value(&mut self) {
        self.state = if self.depth == 0 {
            State::Done
        } else {
            State::AfterValue
        };
    }

    fn emit_value(&mut self, value: Value, on_event: &mut impl FnMut(Event)) {
        on_event(Event::Value {
            depth: self.depth,
            key: self.current_key(),
            value,
        });
        self.after_value();
    }

    fn emit_token(&mut self, number: bool, on_event: &mut impl FnMut(Event)) {
        let value = if self.token_overflow {
            Value::TooLong
        } else if number {
            Value::Number(&self.token[..self.token_len])
        } else {
            Value::String(&self.token[..self.token_len])
        };
        let event = Event::Value {
            depth: self.depth,
            key: self.current_key(),
            value,
        };
        on_event(event);
        self.after_value();
    }

    fn open(
        &mut self,
        container: Container,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), JsonError> {
        if self.depth == MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        on_event(Event::Begin {
            depth: self.depth,
            key: self.current_key(),
            container,
        });
        self.stack[self.depth] = container;
        self.key_lens[self.depth] = 0;
        self.depth += 1;
        self.state = match container {
            Container::Object => State::KeyOrEnd,
            Container::Array => State::ValueOrEnd,
        };
        Ok(())
    }

    fn close(
        &mut self,
        container: Container,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), JsonError> {
        if self.depth == 0 || self.stack[self.depth - 1] != container {
            return Err(JsonError::Syntax);
        }
        self.depth -= 1;
        on_event(Event::End {
            depth: self.depth,
            container,
        });
        self.after_value();
        Ok(())
    }

    fn start_value(&mut self, b: u8, on_event: &mut impl FnMut(Event)) -> Result<(), JsonError> {
        match b {
            b'{' => self.open(Container::Object, on_event)?,
            b'[' => self.open(Container::Array, on_event)?,
            b'"' => {
                self.start_token();
                self.state = State::String { key: false };
            }
            b'-' | b'0'..=b'9' => {
                self.start_token();
                self.push_token(b);
                self.state = State::Number;
            }
            b't' | b'f' | b'n' => {
                self.start_token();
                self.push_token(b);
                self.state = State::Literal;
            }
            _ => return Err(JsonError::Syntax),
        }
        Ok(())
    }

    fn end_string(&mut self, key: bool, on_event: &mut impl FnMut(Event)) {
        if key {
            let level = self.depth - 1;
            let len = if self.token_overflow {
                0
            } else {
                self.token_len
            };
            self.keys[level][..len].copy_from_slice(&self.token[..len]);
            self.key_lens[level] = len;
            self.state = State::Colon;
        } else {
            self.emit_token(false, on_event);
        }
    }

    fn end_literal(&mut self, on_event: &mut impl FnMut(Event)) -> Result<(), JsonError> {
        let value = match &self.token[..self.token_len] {
            b"true" => Value::Bool(true),
            b"false" => Value::Bool(false),
            b"null" => Value::Null,
            _ => return Err(JsonError::Syntax),
        };
        self.emit_value(value, on_event);
        Ok(())
    }

    fn step(&mut self, b: u8, on_event: &mut impl FnMut(Event)) -> Result<(), JsonError> {
        let whitespace = matches!(b, b' ' | b'\t' | b'\n' | b'\r');
        match self.state {
            State::String { key } => match b {
                b'"' => self.end_string(key, on_event),
                b'\\' => self.state = State::Escape { key },
                0x00..=0x1f => return Err(JsonError::Syntax),
                _ => self.push_token(b),
            },
            State::Escape { key } => {
                let decoded = match b {
                    b'"' | b'\\' | b'/' => b,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        self.state = State::Unicode {
                            key,
                            digits: 0,
                            code: 0,
                        };
                        return Ok(());
                    }
                    _ => return Err(JsonError::Syntax),
                };
                self.push_token(decoded);
                self.state = State::String { key };
            }
            State::Unicode { key, digits, code } => {
                let code = (code << 4) | hex_digit(b).ok_or(JsonError::Syntax)?;
                if digits == 3 {
                    self.push_char(code);
                    self.state = State::String { key };
                } else {
                    self.state = State::Unicode {
                        key,
                        digits: digits + 1,
                        code,
                    };
                }
            }
            State::Number => {
                if matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.push_token(b);
                } else {
                    self.emit_token(true, on_event);
                    return self.step(b, on_event);
                }
            }
            State::Literal => {
                if b.is_ascii_lowercase() {
                    self.push_token(b);
                } else {
                    self.end_literal(on_event)?;
                    return self.step(b, on_event);
                }
            }
            _ if whitespace => {}
            State::Value => self.start_value(b, on_event)?,
            State::ValueOrEnd => match b {
                b']' => self.close(Container::Array, on_event)?,
                _ => self.start_value(b, on_event)?,
            },
            State::KeyOrEnd | State::Key => match b {
                b'}' if self.state == State::KeyOrEnd => self.close(Container::Object, on_event)?,
                b'"' => {
                    self.start_token();
                    self.state = State::String { key: true };
                }
                _ => return Err(JsonError::Syntax),
            },
            State::Colon => match b {
                b':' => self.state = State::Value,
                _ => return Err(JsonError::Syntax),
            },
            State::AfterValue => match b {
                b',' => {
                    self.state = match self.stack[self.depth - 1] {
                        Container::Object => State::Key,
                        Container::Array => State::Value,
                    }
                }
                b'}' => self.close(Container::Object, on_event)?,
                b']' => self.close(Container::Array, on_event)?,
                _ => return Err(JsonError::Syntax),
            },
            State::Done => return Err(JsonError::Syntax),
        }
        Ok(())
    }

    pub fn feed(
        &mut self,
        chunk: &[u8],
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), JsonError> {
        for &b in chunk {
            self.step(b, on_event)?;
        }
        Ok(())
    }

    /// The document must be one complete top-level object or array.
    pub fn finish(&self) -> Result<(), JsonError> {
        if self.state == State::Done {
            Ok(())
        } else {
            Err(JsonError::Incomplete)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(doc: &[u8], chunk: usize) -> Result<std::vec::Vec<std::string::String>, JsonError> {
        let mut out = std::vec::Vec::new();
        let mut parser = Parser::new();
        let mut record = |e: Event| out.push(std::format!("{e:?}"));
        for part in doc.chunks(chunk) {
            parser.feed(part, &mut record)?;
        }
        parser.finish()?;
        Ok(out)
    }

    #[test]
    fn events_are_identical_whatever_the_chunking() {
        let doc = br#"[{"id": 12, "name": "C\u00f4te \"d'Ivoire\"", "cities": [{"id": 3}], "ok": true, "x": null}]"#;
        let whole = trace(doc, doc.len()).expect("valid");
        for chunk in [1, 2, 3, 7] {
            assert_eq!(trace(doc, chunk).expect("valid"), whole, "chunk {chunk}");
        }
        assert!(whole.contains(&std::format!(
            "{:?}",
            Event::Value {
                depth: 2,
                key: b"name",
                value: Value::String("Côte \"d'Ivoire\"".as_bytes())
            }
        )));
        assert!(whole.contains(&std::format!(
            "{:?}",
            Event::Value {
                depth: 4,
                key: b"id",
                value: Value::Number(b"3")
            }
        )));
    }

    #[test]
    fn malformed_documents_are_rejected() {
        let cases: [(&[u8], JsonError); 6] = [
            (b"[1,]", JsonError::Syntax),
            (b"{\"a\" 1}", JsonError::Syntax),
            (b"[1}", JsonError::Syntax),
            (b"[tru]", JsonError::Syntax),
            (b"[1", JsonError::Incomplete),
            (b"[1] [2]", JsonError::Syntax),
        ];
        for (doc, expected) in cases {
            assert_eq!(
                trace(doc, 1).err(),
                Some(expected),
                "{:?}",
                core::str::from_utf8(doc)
            );
        }
    }

    #[test]
    fn nesting_beyond_limit_fails_instead_of_overflowing() {
        let doc = [b'['; MAX_DEPTH + 1];
        assert_eq!(trace(&doc, 4).err(), Some(JsonError::TooDeep));
    }

    #[test]
    fn oversized_string_is_reported_not_truncated_silently() {
        let mut doc = std::vec::Vec::from(&b"[\""[..]);
        doc.extend(core::iter::repeat_n(b'a', MAX_TOKEN + 1));
        doc.extend_from_slice(b"\"]");
        let events = trace(&doc, 16).expect("valid");
        assert_eq!(
            events[1],
            std::format!(
                "{:?}",
                Event::Value {
                    depth: 1,
                    key: b"",
                    value: Value::TooLong
                }
            )
        );
    }
}
