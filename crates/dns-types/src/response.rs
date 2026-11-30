//! Responses made up rather than asked for (`FixedResponse*` in sing-box's `dns/client.go`).

use std::net::IpAddr;

use crate::message::{CLASS_INET, Message, Question, Record, TYPE_A, TYPE_AAAA};

/// A response with this code and nothing else, flags as sing-box sets them.
pub fn status(query: &Message, rcode: u16) -> Message {
    let mut response = Message {
        id: query.id,
        questions: query.questions.clone(),
        ..Message::default()
    };
    response.set_response(true);
    response.set_authoritative(true);
    response.set_recursion_desired(true);
    response.set_recursion_available(true);
    response.set_rcode(rcode);
    response
}

/// A successful response with the addresses of the question's family.
pub fn addresses(id: u16, question: &Question, addresses: &[IpAddr], ttl: u32) -> Message {
    let mut response = status(
        &Message {
            id,
            questions: vec![question.clone()],
            ..Message::default()
        },
        0,
    );
    for address in addresses {
        let (rtype, data) = match address.to_canonical() {
            IpAddr::V4(v4) if question.qtype == TYPE_A => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) if question.qtype == TYPE_AAAA => (TYPE_AAAA, v6.octets().to_vec()),
            _ => continue,
        };
        response.answers.push(Record {
            name: question.name.clone(),
            rtype,
            class: CLASS_INET,
            ttl,
            data,
        });
    }
    response
}
