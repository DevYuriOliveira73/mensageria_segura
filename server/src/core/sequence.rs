use std::collections::HashMap;

pub fn aceitar_seq_no(
    seq_recv: &mut HashMap<String, u64>,
    recipient_id: &str,
    seq_no: usize,
) -> Result<(), &'static str> {
    let seq_no = u64::try_from(seq_no).map_err(|_| "seq_no excede 64 bits")?;
    let expected = seq_recv.entry(recipient_id.to_string()).or_insert(0);
    if seq_no != *expected {
        return Err("seq_no fora da sequência esperada");
    }

    *expected = (*expected)
        .checked_add(1)
        .ok_or("contador de sequência esgotado")?;
    Ok(())
}

