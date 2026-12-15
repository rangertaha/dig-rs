//! JSON output for --json: one object per lookup.

use serde_json::{Value, json};

use crate::client::Response;
use crate::dig::{addr_text, option_text};
use crate::text::{self, Style};
use crate::wire::{Message, Record, opcode_name, rcode};

/// A record: owner, type, class, TTL and the data in presentation format.
pub fn record(r: &Record) -> Value {
    json!({
        "name": r.name.to_string(),
        "type": r.rtype.to_string(),
        "class": r.class.to_string(),
        "ttl": r.ttl,
        "data": text::rdata(&r.rdata, &Style::default()),
    })
}

/// The question of a message, or null when it has none.
pub fn question(m: &Message) -> Value {
    match m.questions.first() {
        Some(q) => json!({
            "name": q.name.to_string(),
            "type": q.qtype.to_string(),
            "class": q.qclass.to_string(),
        }),
        None => Value::Null,
    }
}

/// A whole message.
pub fn message(m: &Message) -> Value {
    let h = &m.header;
    let flags: Vec<&str> = [
        (h.qr, "qr"),
        (h.aa, "aa"),
        (h.tc, "tc"),
        (h.rd, "rd"),
        (h.ra, "ra"),
        (h.ad, "ad"),
        (h.cd, "cd"),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, n)| *n)
    .collect();
    let section = |recs: &[Record]| recs.iter().map(record).collect::<Vec<_>>();
    let edns = m.edns.as_ref().map(|e| {
        json!({
            "version": e.version,
            "udp_size": e.udp_size,
            "dnssec_ok": e.dnssec_ok,
            "options": e.options.iter().map(|o| option_text(o, None)).collect::<Vec<_>>(),
        })
    });
    json!({
        "id": h.id,
        "opcode": opcode_name(h.opcode),
        "status": rcode::name(m.rcode()),
        "flags": flags,
        "question": m.questions.iter().map(|q| json!({
            "name": q.name.to_string(),
            "type": q.qtype.to_string(),
            "class": q.qclass.to_string(),
        })).collect::<Vec<_>>(),
        "answer": section(&m.answers),
        "authority": section(&m.authority),
        "additional": section(&m.additional),
        "edns": edns,
    })
}

/// A reply with where and how it came.
pub fn response(query: &Message, r: &Response, label: &str) -> Value {
    json!({
        "query": question(query),
        "server": addr_text(&r.server),
        "server_name": label,
        "transport": r.transport.to_string(),
        "query_time_ms": r.elapsed.as_millis() as u64,
        "msg_size": r.size,
        "response": message(&r.message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Transport;
    use crate::rdata::RData;
    use crate::wire::{Class, Edns, EdnsOption, Name, RType};

    #[test]
    fn json_shape() {
        let mut m = Message::query(Name::parse("example.com").unwrap(), RType::A, Class::IN);
        m.header.qr = true;
        m.edns = Some(Edns {
            options: vec![EdnsOption {
                code: 3,
                data: b"x".to_vec(),
            }],
            ..Edns::default()
        });
        m.answers.push(Record::new(
            Name::parse("example.com").unwrap(),
            5,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
        let r = Response {
            message: m.clone(),
            size: 10,
            raw: vec![],
            server: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Udp,
            elapsed: std::time::Duration::from_millis(2),
        };
        let v = response(&m, &r, "localhost");
        assert_eq!(v["server"], "127.0.0.1#53");
        assert_eq!(v["response"]["flags"], json!(["qr", "rd"]));
        assert_eq!(v["response"]["answer"][0]["data"], "192.0.2.1");
        assert_eq!(v["response"]["edns"]["options"][0], "NSID: 78 (\"x\")");
        assert_eq!(v["query"]["type"], "A");
        let empty = Message::default();
        assert_eq!(question(&empty), Value::Null);
        assert_eq!(message(&empty)["edns"], Value::Null);
    }
}
