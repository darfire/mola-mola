//! Messages whose definitions are known. Those in `shop.pb` are of:
//!
//! ```text
//! package shop;
//! message Item {
//!     string name = 1; uint32 quantity = 2; Color color = 3; repeated Price prices = 4;
//!     map<string, int64> stock = 5;
//!     message Price { double amount = 1; string currency = 2; }
//! }
//! enum Color { NONE = 0; RED = 1; FADED = -1; }
//! message Everything { ...; repeated sint32 many = 16; ...; Everything deeper = 2000; }
//! message Receipt { string id = 1; }
//! service Cart {
//!     rpc AddItem(Item) returns (Receipt);
//!     rpc Watch(stream Receipt) returns (stream Everything);
//! }
//! ```

use mola_protocols::protobuf::{Schema, Typed, Value};

fn shop() -> Schema {
    Schema::read(include_bytes!("data/shop.pb")).unwrap()
}

const APPLE: &[u8] = b"\x0a\x05apple\x10\x03\x18\x01\x22\x0e\x09\0\0\0\0\0\0\xf8\x3f\x12\x03EUR\
                       \x2a\x06\x0a\x02nl\x10\x07";

#[test]
fn names_and_types() {
    let schema = shop();
    let item = schema.message("shop.Item").unwrap().read(APPLE);
    let expected = r#"{name: "apple", quantity: 3, color: RED, prices: {amount: 1.5, currency: "EUR"}, stock: {key: "nl", value: 7}}"#;
    assert_eq!(item.to_string(), expected);
    assert_eq!(item.get("name"), Some(Typed::Text("apple")));
    assert_eq!(item.get("quantity"), Some(Typed::Uint(3)));
    assert_eq!(item.get("color"), Some(Typed::Enum(1, Some("RED"))));
    let Some(Typed::Message(price)) = item.get("prices") else {
        panic!("{item}");
    };
    assert_eq!(price.definition().name(), "shop.Item.Price");
    assert_eq!(price.get("amount"), Some(Typed::Double(1.5)));
    assert_eq!(item.get("nothing"), None);
}

#[test]
fn methods_say_which_messages() {
    let schema = shop();
    let method = schema.method("/shop.Cart/AddItem").unwrap();
    assert_eq!(method.request().name(), "shop.Item");
    assert_eq!(method.response().name(), "shop.Receipt");
    let watch = schema.method("/shop.Cart/Watch").unwrap();
    assert_eq!(watch.response().name(), "shop.Everything");
    assert!(schema.method("/shop.Cart/Other").is_none());
    assert!(schema.message("shop.Color").is_none());
}

#[test]
fn what_the_definition_does_not_have() {
    let schema = shop();
    let receipt = schema.message("shop.Receipt").unwrap();
    let show = |bytes: &[u8]| receipt.read(bytes).to_string();
    assert_eq!(show(b""), "{}");
    // Another field, and a number where text should be.
    assert_eq!(show(b"\x10\x05\x08\x07"), "{2: 5, id: 7}");
    assert_eq!(show(b"\x0a\x02\xff\x1b"), r#"{id: b"\xff\x1b"}"#);
    // Text cannot have terminal commands.
    assert_eq!(show(b"\x0a\x03a\x1b["), r#"{id: "a\u{1b}["}"#);
    assert_eq!(show(b"\x0a\x01a\x0a\x09b"), r#"{id: "a", malformed}"#);
    assert_eq!(show(b"\xff"), "{malformed}");
    let mut items = receipt.read(b"\x0a\x01a\x0a\x09b").items();
    assert_eq!((items.by_ref().count(), items.is_malformed()), (1, true));
    // A choice without a name.
    let item = schema.message("shop.Item").unwrap();
    assert_eq!(item.read(b"\x18\x09").to_string(), "{color: 9}");
}

#[test]
fn several_numbers_in_one() {
    let schema = shop();
    let everything = schema.message("shop.Everything").unwrap();
    // As one, or each on its own.
    for bytes in [
        &b"\x82\x01\x03\x01\x02\x03"[..],
        b"\x80\x01\x01\x82\x01\x02\x02\x03",
    ] {
        let shown = everything.read(bytes).to_string();
        assert_eq!(shown, "{many: -1, many: 1, many: -2}");
    }
    let message = everything.read(b"\x82\x01\x03\x01\x02\xff\x08\x01");
    let found: Vec<_> = message.items().map(|item| item.value).collect();
    let cut = Typed::Unknown(Value::Bytes(b"\xff"));
    assert_eq!(found[..3], [Typed::Int(-1), Typed::Int(1), cut]);
}

#[test]
fn messages_in_messages_have_an_end() {
    let schema = shop();
    let everything = schema.message("shop.Everything").unwrap();
    let mut bytes = Vec::new();
    while bytes.len() < 2_000 {
        let mut len = bytes.len();
        let mut outer = vec![0x82, 0x7d];
        while len >= 0x80 {
            outer.push(len as u8 | 0x80);
            len >>= 7;
        }
        outer.push(len as u8);
        outer.extend(&bytes);
        bytes = outer;
    }
    let shown = everything.read(&bytes).to_string();
    assert!(shown.contains("{...}") && shown.len() < 1000, "{shown}");
}

#[test]
fn not_definitions() {
    assert!(Schema::read(b"").unwrap().message("a").is_none());
    for wrong in [
        &b"syntax = \"proto3\";"[..],
        b"\x0a\x09a",
        b"\x0a\x02\x22\x00",
    ] {
        let error = Schema::read(wrong).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
