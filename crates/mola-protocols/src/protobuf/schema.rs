//! Definitions of messages, and what they say about one.

use std::collections::HashMap;
use std::fmt::{self, Write};
use std::io;
use std::path::Path;

use super::{Fields, Value, array, varint};

/// Definitions of messages and services, in the form that the Protocol Buffers
/// compiler writes:
///
/// ```text
/// protoc --include_imports --descriptor_set_out=api.pb shop.proto
/// ```
///
/// Reading a message is lazy: only what is looked at gets decoded.
///
/// ```no_run
/// use mola_core::{Raw, Tap};
/// use mola_protocols::protobuf::Schema;
/// use mola_protocols::{ethernet, grpc, http2, ipv4, tcp};
///
/// let schema = Schema::open("api.pb")?;
/// Tap::new(Vec::new())
///     .graph(|g| {
///         g.start(ethernet::ETHERNET)
///             .then(ipv4::IPV4)
///             .then(tcp::TCP)
///             .then(http2::Http2::new().open_streams())
///             .then(Raw::new())
///             .then(grpc::Grpc::new());
///     })
///     .on(grpc::MESSAGE, move |log: &mut Vec<String>, event| {
///         let method = event.value(grpc::METHOD).map(|method| method.to_string());
///         if let Some(method) = method.and_then(|method| schema.method(&method)) {
///             // The other side sends answers.
///             let message = method.request().read(event.bytes);
///             // Such as {name: "apple", quantity: 3, color: RED}
///             log.push(message.to_string());
///             // Or a single field:
///             let _quantity = message.get("quantity");
///         }
///     });
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct Schema {
    messages: Vec<MessageType>,
    enums: Vec<EnumType>,
    /// By full name, without a dot in front.
    names: HashMap<String, Named>,
    /// By path, as in `/shop.Cart/AddItem`: what goes in and what comes out.
    methods: HashMap<String, (usize, usize)>,
}

#[derive(Debug, Clone, Copy)]
enum Named {
    Message(usize),
    Enum(usize),
}

#[derive(Debug, Clone)]
struct MessageType {
    name: String,
    /// Sorted by number.
    fields: Vec<FieldType>,
}

#[derive(Debug, Clone)]
struct FieldType {
    number: u32,
    name: String,
    kind: Kind,
}

#[derive(Debug, Clone)]
struct EnumType {
    values: Vec<(i32, String)>,
}

/// A field's type.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Double,
    Float,
    /// A signed integer as it is.
    Int,
    Int32,
    Uint,
    Uint32,
    /// Signed, so that small negative numbers are short.
    Sint,
    Fixed64,
    Fixed32,
    Sfixed64,
    Sfixed32,
    Bool,
    Text,
    Bytes,
    /// By their places. `None` if they were left out of the definitions.
    Message(Option<usize>),
    Enum(Option<usize>),
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Text in the definitions.
fn text(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| malformed("a name that is not text"))
}

fn join(scope: &str, name: &str) -> String {
    match scope {
        "" => name.to_owned(),
        scope => format!("{scope}.{name}"),
    }
}

/// How deep messages can be defined within others.
const MAX_NESTED: usize = 32;

/// How deep messages within others are shown.
const MAX_SHOWN: usize = 32;

/// Every field, and an error if the message is malformed.
fn read_all(message: &[u8]) -> io::Result<Vec<(u32, Value<'_>)>> {
    let mut fields = Fields::new(message);
    let all = fields.by_ref().collect();
    match fields.rest().is_empty() {
        true => Ok(all),
        false => Err(malformed("not a set of definitions")),
    }
}

/// The last one with this number, as is the rule for those that occur once.
fn bytes_of<'a>(fields: &[(u32, Value<'a>)], number: u32) -> Option<&'a [u8]> {
    each(fields, number).last()
}

fn each<'a>(fields: &[(u32, Value<'a>)], number: u32) -> impl Iterator<Item = &'a [u8]> {
    fields.iter().filter_map(move |(n, value)| match value {
        Value::Bytes(bytes) if *n == number => Some(*bytes),
        _ => None,
    })
}

fn number_of(fields: &[(u32, Value<'_>)], number: u32) -> Option<u64> {
    let mut found = fields.iter().filter_map(|(n, value)| match value {
        Value::Varint(value) if *n == number => Some(*value),
        _ => None,
    });
    found.next_back()
}

fn name_of<'a>(fields: &[(u32, Value<'a>)]) -> io::Result<&'a str> {
    let name = bytes_of(fields, 1).map(text).transpose()?;
    name.filter(|name| !name.is_empty())
        .ok_or_else(|| malformed("a definition without a name"))
}

/// A message whose fields are still to be read, since they can use what is defined later.
struct Unread<'a> {
    message: usize,
    fields: Vec<&'a [u8]>,
}

impl Schema {
    /// Reads a file.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::read(&std::fs::read(path)?)
    }

    /// Reads the same from memory.
    pub fn read(definitions: &[u8]) -> io::Result<Self> {
        let mut schema = Self::default();
        let mut unread = Vec::new();
        let mut services = Vec::new();
        for file in each(&read_all(definitions)?, 1) {
            let file = read_all(file)?;
            let package = bytes_of(&file, 2).map_or(Ok(""), text)?;
            for message in each(&file, 4) {
                schema.add_message(package, message, 0, &mut unread)?;
            }
            for one in each(&file, 5) {
                schema.add_enum(package, one)?;
            }
            services.extend(each(&file, 6).map(|service| (package, service)));
        }
        for Unread { message, fields } in unread {
            let scope = schema.messages[message].name.clone();
            let mut read = Vec::new();
            for field in fields {
                read.push(schema.field(&scope, &read_all(field)?)?);
            }
            read.sort_by_key(|field| field.number);
            schema.messages[message].fields = read;
        }
        for (package, service) in services {
            let service = read_all(service)?;
            let scope = join(package, name_of(&service)?);
            for method in each(&service, 2) {
                let method = read_all(method)?;
                let path = format!("/{scope}/{}", name_of(&method)?);
                let message = |number| {
                    let name = bytes_of(&method, number).map_or(Ok(""), text)?;
                    match schema.find(&scope, name) {
                        Some(Named::Message(index)) => Ok(index),
                        _ => Err(malformed("a method whose message is not defined")),
                    }
                };
                let types = (message(2)?, message(3)?);
                schema.methods.insert(path, types);
            }
        }
        Ok(schema)
    }

    fn add_message<'a>(
        &mut self,
        scope: &str,
        message: &'a [u8],
        depth: usize,
        unread: &mut Vec<Unread<'a>>,
    ) -> io::Result<()> {
        if depth == MAX_NESTED {
            return Err(malformed("messages within too many others"));
        }
        let parts = read_all(message)?;
        let name = join(scope, name_of(&parts)?);
        let index = self.messages.len();
        self.names.insert(name.clone(), Named::Message(index));
        self.messages.push(MessageType {
            name: name.clone(),
            fields: Vec::new(),
        });
        unread.push(Unread {
            message: index,
            fields: each(&parts, 2).collect(),
        });
        for nested in each(&parts, 3) {
            self.add_message(&name, nested, depth + 1, unread)?;
        }
        for one in each(&parts, 4) {
            self.add_enum(&name, one)?;
        }
        Ok(())
    }

    fn add_enum(&mut self, scope: &str, definition: &[u8]) -> io::Result<()> {
        let parts = read_all(definition)?;
        let name = join(scope, name_of(&parts)?);
        let mut values = Vec::new();
        for value in each(&parts, 2) {
            let value = read_all(value)?;
            let number = number_of(&value, 2).unwrap_or(0) as i32;
            values.push((number, name_of(&value)?.to_owned()));
        }
        self.names.insert(name, Named::Enum(self.enums.len()));
        self.enums.push(EnumType { values });
        Ok(())
    }

    /// Finds a type by its name. With a dot in front it is complete. Otherwise it is looked
    /// for from `scope` outwards.
    fn find(&self, scope: &str, name: &str) -> Option<Named> {
        if let Some(name) = name.strip_prefix('.') {
            return self.names.get(name).copied();
        }
        let mut scope = scope;
        loop {
            if let Some(found) = self.names.get(&join(scope, name)) {
                return Some(*found);
            }
            if scope.is_empty() {
                return None;
            }
            scope = scope.rsplit_once('.').map_or("", |(outer, _)| outer);
        }
    }

    fn field(&self, scope: &str, parts: &[(u32, Value<'_>)]) -> io::Result<FieldType> {
        let of = bytes_of(parts, 6).map_or(Ok(""), text)?;
        let message = || match self.find(scope, of) {
            Some(Named::Message(index)) => Some(index),
            _ => None,
        };
        let one_of = || match self.find(scope, of) {
            Some(Named::Enum(index)) => Some(index),
            _ => None,
        };
        let kind = match number_of(parts, 5) {
            Some(1) => Kind::Double,
            Some(2) => Kind::Float,
            Some(3) => Kind::Int,
            Some(5) => Kind::Int32,
            Some(4) => Kind::Uint,
            Some(13) => Kind::Uint32,
            Some(6) => Kind::Fixed64,
            Some(7) => Kind::Fixed32,
            Some(15) => Kind::Sfixed32,
            Some(16) => Kind::Sfixed64,
            Some(17 | 18) => Kind::Sint,
            Some(8) => Kind::Bool,
            Some(9) => Kind::Text,
            Some(12) => Kind::Bytes,
            // Groups are written in another way, which is not read.
            Some(10 | 11) => Kind::Message(message()),
            Some(14) => Kind::Enum(one_of()),
            _ => return Err(malformed("a field of an unknown type")),
        };
        let number = number_of(parts, 3).and_then(|number| number.try_into().ok());
        Ok(FieldType {
            number: number.ok_or_else(|| malformed("a field without a number"))?,
            name: name_of(parts)?.to_owned(),
            kind,
        })
    }

    /// The definition of a message, by its full name, such as `shop.Item`.
    pub fn message(&self, name: &str) -> Option<Definition<'_>> {
        match self.names.get(name)? {
            Named::Message(index) => Some(self.definition(*index)),
            Named::Enum(_) => None,
        }
    }

    /// The method that gRPC calls by this path, such as `/shop.Cart/AddItem`.
    pub fn method(&self, path: &str) -> Option<Method<'_>> {
        let (request, response) = *self.methods.get(path)?;
        Some(Method {
            request: self.definition(request),
            response: self.definition(response),
        })
    }

    fn definition(&self, index: usize) -> Definition<'_> {
        Definition {
            schema: self,
            message: &self.messages[index],
        }
    }
}

/// The messages of a method.
#[derive(Debug, Clone, Copy)]
pub struct Method<'s> {
    request: Definition<'s>,
    response: Definition<'s>,
}

impl<'s> Method<'s> {
    /// What the client sends.
    pub fn request(&self) -> Definition<'s> {
        self.request
    }

    /// What the server sends.
    pub fn response(&self) -> Definition<'s> {
        self.response
    }
}

/// The definition of one kind of message.
#[derive(Clone, Copy)]
pub struct Definition<'s> {
    schema: &'s Schema,
    message: &'s MessageType,
}

impl<'s> Definition<'s> {
    /// Its full name, such as `shop.Item`.
    pub fn name(&self) -> &'s str {
        &self.message.name
    }

    /// Takes these bytes as such a message. Nothing is decoded yet.
    pub fn read<'a>(&self, bytes: &'a [u8]) -> Message<'s, 'a> {
        Message {
            definition: *self,
            bytes,
        }
    }
}

impl fmt::Debug for Definition<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Definition({})", self.name())
    }
}

/// A message whose definition is known. Shown as `{name: "apple", quantity: 3}`.
#[derive(Clone, Copy)]
pub struct Message<'s, 'a> {
    definition: Definition<'s>,
    bytes: &'a [u8],
}

impl<'s, 'a> Message<'s, 'a> {
    /// What kind of message it is.
    pub fn definition(&self) -> Definition<'s> {
        self.definition
    }

    /// Its bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// What it has, in order. Fields with several values come once for each. Senders leave
    /// out those with a default value, such as 0.
    pub fn items(&self) -> Items<'s, 'a> {
        Items {
            definition: self.definition,
            fields: Fields::new(self.bytes),
            packed: None,
        }
    }

    /// The value of a field by its name. The last one if it has several, as is the rule for
    /// fields that are to have one.
    pub fn get(&self, name: &str) -> Option<Typed<'s, 'a>> {
        let items = self.items().filter(|item| item.name == Some(name));
        items.last().map(|item| item.value)
    }

    fn show(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        if depth == MAX_SHOWN {
            return f.write_str("{...}");
        }
        f.write_char('{')?;
        let mut items = self.items();
        let mut first = true;
        for item in items.by_ref() {
            if !std::mem::take(&mut first) {
                f.write_str(", ")?;
            }
            match item.name {
                Some(name) => write!(f, "{name}: ")?,
                None => write!(f, "{}: ", item.number)?,
            }
            match item.value {
                Typed::Message(message) => message.show(f, depth + 1)?,
                value => write!(f, "{value}")?,
            }
        }
        if items.is_malformed() {
            f.write_str(if first { "malformed" } else { ", malformed" })?;
        }
        f.write_char('}')
    }
}

impl PartialEq for Message<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.definition.name() == other.definition.name() && self.bytes == other.bytes
    }
}

impl fmt::Display for Message<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.show(f, 0)
    }
}

impl fmt::Debug for Message<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {self}", self.definition.name())
    }
}

/// A field of a message, with one value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Item<'s, 'a> {
    /// The field's number.
    pub number: u32,
    /// Its name, if the definition has it.
    pub name: Option<&'s str>,
    /// What it has.
    pub value: Typed<'s, 'a>,
}

/// A value whose type is known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Typed<'s, 'a> {
    /// Any signed integer.
    Int(i64),
    /// Any unsigned integer.
    Uint(u64),
    /// A `double`.
    Double(f64),
    /// A `float`.
    Float(f32),
    /// Yes or no.
    Bool(bool),
    /// Text.
    Text(&'a str),
    /// Bytes, or text that is not UTF-8.
    Bytes(&'a [u8]),
    /// One of several choices, with its name if the definition has it.
    Enum(i32, Option<&'s str>),
    /// Another message.
    Message(Message<'s, 'a>),
    /// Something that the definition does not have, or has as something else.
    Unknown(Value<'a>),
}

impl fmt::Display for Typed<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(number) => write!(f, "{number}"),
            Self::Uint(number) => write!(f, "{number}"),
            Self::Double(number) => write!(f, "{number}"),
            Self::Float(number) => write!(f, "{number}"),
            Self::Bool(yes) => write!(f, "{yes}"),
            // Escaped, since it can be anything, such as terminal commands.
            Self::Text(text) => write!(f, "{text:?}"),
            Self::Bytes(bytes) | Self::Unknown(Value::Bytes(bytes)) => {
                write!(f, "b\"{}\"", bytes.escape_ascii())
            }
            Self::Enum(number, name) => match name {
                Some(name) => f.write_str(name),
                None => write!(f, "{number}"),
            },
            Self::Message(message) => message.show(f, 0),
            Self::Unknown(Value::Varint(number) | Value::Fixed64(number)) => write!(f, "{number}"),
            Self::Unknown(Value::Fixed32(number)) => write!(f, "{number}"),
        }
    }
}

/// What a message has. Made by [`Message::items`].
#[derive(Debug, Clone)]
pub struct Items<'s, 'a> {
    definition: Definition<'s>,
    fields: Fields<'a>,
    /// Numbers that are left of a field that has them all in one.
    packed: Option<(&'s FieldType, &'a [u8])>,
}

impl<'s, 'a> Items<'s, 'a> {
    /// Whether it ended early, since the rest of the message is not as it should be.
    /// Only known once it ended.
    pub fn is_malformed(&self) -> bool {
        !self.fields.rest().is_empty()
    }

    fn item(&self, field: &'s FieldType, value: Typed<'s, 'a>) -> Item<'s, 'a> {
        Item {
            number: field.number,
            name: Some(&field.name),
            value,
        }
    }

    /// The next of several numbers.
    fn unpack(&mut self) -> Option<Item<'s, 'a>> {
        let (field, all) = self.packed.take()?;
        if all.is_empty() {
            return None;
        }
        let mut rest = all;
        let value = match field.kind.width()? {
            Width::Varint => varint(&mut rest).map(Value::Varint),
            Width::Four => array(&mut rest).map(|b| Value::Fixed32(u32::from_le_bytes(b))),
            Width::Eight => array(&mut rest).map(|b| Value::Fixed64(u64::from_le_bytes(b))),
        };
        let Some(value) = value else {
            return Some(self.item(field, Typed::Unknown(Value::Bytes(all))));
        };
        self.packed = Some((field, rest));
        Some(self.item(field, field.kind.typed(self.definition.schema, value)))
    }
}

impl<'s, 'a> Iterator for Items<'s, 'a> {
    type Item = Item<'s, 'a>;

    fn next(&mut self) -> Option<Item<'s, 'a>> {
        loop {
            if let Some(item) = self.unpack() {
                return Some(item);
            }
            let (number, value) = self.fields.next()?;
            let fields = &self.definition.message.fields;
            let Ok(at) = fields.binary_search_by_key(&number, |field| field.number) else {
                return Some(Item {
                    number,
                    name: None,
                    value: Typed::Unknown(value),
                });
            };
            let field = &fields[at];
            match value {
                // Whatever the definition says, readers have to accept both ways.
                Value::Bytes(bytes) if field.kind.width().is_some() => {
                    self.packed = Some((field, bytes));
                }
                value => {
                    let value = field.kind.typed(self.definition.schema, value);
                    return Some(self.item(field, value));
                }
            }
        }
    }
}

/// How a number is written.
enum Width {
    Varint,
    Four,
    Eight,
}

impl Kind {
    /// `None` if it is not a number.
    fn width(self) -> Option<Width> {
        Some(match self {
            Self::Double | Self::Fixed64 | Self::Sfixed64 => Width::Eight,
            Self::Float | Self::Fixed32 | Self::Sfixed32 => Width::Four,
            Self::Text | Self::Bytes | Self::Message(_) => return None,
            _ => Width::Varint,
        })
    }

    fn typed<'s, 'a>(self, schema: &'s Schema, value: Value<'a>) -> Typed<'s, 'a> {
        match (self, value) {
            (Self::Double, Value::Fixed64(bits)) => Typed::Double(f64::from_bits(bits)),
            (Self::Float, Value::Fixed32(bits)) => Typed::Float(f32::from_bits(bits)),
            (Self::Int, Value::Varint(number)) => Typed::Int(number as i64),
            (Self::Int32, Value::Varint(number)) => Typed::Int((number as i32).into()),
            (Self::Uint, Value::Varint(number)) => Typed::Uint(number),
            (Self::Uint32, Value::Varint(number)) => Typed::Uint((number as u32).into()),
            (Self::Sint, Value::Varint(number)) => {
                Typed::Int((number >> 1) as i64 ^ -((number & 1) as i64))
            }
            (Self::Fixed64, Value::Fixed64(number)) => Typed::Uint(number),
            (Self::Fixed32, Value::Fixed32(number)) => Typed::Uint(number.into()),
            (Self::Sfixed64, Value::Fixed64(number)) => Typed::Int(number as i64),
            (Self::Sfixed32, Value::Fixed32(number)) => Typed::Int((number as i32).into()),
            (Self::Bool, Value::Varint(number)) => Typed::Bool(number != 0),
            (Self::Text, Value::Bytes(bytes)) => {
                std::str::from_utf8(bytes).map_or(Typed::Bytes(bytes), Typed::Text)
            }
            (Self::Bytes, Value::Bytes(bytes)) => Typed::Bytes(bytes),
            (Self::Message(Some(index)), Value::Bytes(bytes)) => {
                Typed::Message(schema.definition(index).read(bytes))
            }
            (Self::Enum(of), Value::Varint(number)) => {
                let number = number as i32;
                let values = of.map_or(&[][..], |index| &schema.enums[index].values);
                let name = values.iter().find(|(n, _)| *n == number);
                Typed::Enum(number, name.map(|(_, name)| &**name))
            }
            (_, value) => Typed::Unknown(value),
        }
    }
}
