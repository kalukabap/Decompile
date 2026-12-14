//! Shared decoder wire format. All fields are little-endian; records precede packed ASCII text.
//! One 32-byte record: word, flags, target(u64), text offset, text length, mnemonic length, GPR mask.
use exarmo_aarch64::{BranchKind, Operand, Reg, TokenKind, TokenSink};
use std::fmt::{self, Write};

pub const STRIDE: usize = 32;
pub const MAX_BATCH: usize = 4096;
pub const BRANCH: u32 = 1;
pub const CONDITIONAL: u32 = 2;
pub const CALL: u32 = 4;
pub const RETURN: u32 = 8;
pub const TARGET: u32 = 16;
pub const INVALID: u32 = 32;
// Upstream publishes a template-derived maximum. Allow canonical register spelling growth.
const _: () = assert!(exarmo_aarch64::Instruction::MAX_TEXT + 12 + STRIDE <= 512);

#[derive(Default)]
struct Text {
    text: String,
    scratch: String,
    decimal_immediates: bool,
}

impl TokenSink for Text {
    fn text(&mut self, kind: TokenKind, _operand: Option<u8>, value: &str) -> fmt::Result {
        // Keep the register spelling consumed by the existing CFG and pseudocode layers.
        self.text.push_str(match (kind, value) {
            (TokenKind::Register, "fp") => "x29",
            (TokenKind::Register, "lr") => "x30",
            _ => value,
        });
        Ok(())
    }

    fn value(&mut self, kind: TokenKind, operand: Option<u8>, value: &dyn fmt::Display) -> fmt::Result {
        if let TokenKind::Immediate(number) = kind {
            if self.decimal_immediates { return write!(&mut self.text, "{number}"); }
        }
        self.scratch.clear();
        write!(&mut self.scratch, "{value}")?;
        let rendered = match (kind, self.scratch.as_str()) {
            (TokenKind::Register, "fp") => "x29",
            (TokenKind::Register, "lr") => "x30",
            _ => self.scratch.as_str(),
        };
        let _ = operand;
        self.text.push_str(rendered);
        Ok(())
    }
}

fn gpr_mask(reg: Reg) -> u32 {
    if matches!(reg, Reg::W(_) | Reg::WSp(_) | Reg::X(_) | Reg::XSp(_) | Reg::Gp(_) | Reg::WX(_) | Reg::WXSp(_)) && reg.num() < 31 {
        1u32 << reg.num()
    } else { 0 }
}

pub fn decode(input: &[u8], address: u64, little: bool, output: &mut [u8]) -> Result<usize, &'static str> {
    if input.is_empty() || !input.len().is_multiple_of(4) || input.len() / 4 > MAX_BATCH {
        return Err("Invalid decoder input length");
    }
    let count = input.len() / 4;
    let mut cursor = count * STRIDE;
    if cursor >= output.len() { return Err("Decoder output is too small"); }
    let mut sink = Text { text: String::with_capacity(256), scratch: String::with_capacity(64), decimal_immediates: false };
    for (index, bytes) in input.as_chunks::<4>().0.iter().enumerate() {
        let bytes = *bytes;
        let word = if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) };
        let pc = address.wrapping_add(index as u64 * 4);
        sink.text.clear();
        let mut flags = 0;
        let mut target = 0;
        let mut clobbers = 0;
        match exarmo_aarch64::decode(word) {
            Ok(instruction) => {
                let at = instruction.at(pc);
                let name = instruction.mnemonic().name();
                sink.decimal_immediates = matches!(name, "lsl" | "lsr" | "asr" | "ror" | "ubfx" | "sbfx" | "bfi" | "bfxil" | "ubfiz" | "sbfiz" | "extr" | "tbz" | "tbnz");
                at.write_tokens(&mut sink).map_err(|_| "Instruction formatting failed")?;
                let branch = at.branch();
                let read_only_registers = matches!(name, "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "stp" | "stnp")
                    || name.starts_with("str") || name.starts_with("stur") || name.starts_with("stlr") || name.starts_with("stllr");
                flags |= match branch.kind {
                    BranchKind::Direct | BranchKind::Indirect => BRANCH,
                    BranchKind::DirectCall | BranchKind::IndirectCall => CALL,
                    BranchKind::Return | BranchKind::ExceptionReturn => RETURN,
                    _ => 0,
                };
                if branch.conditional { flags |= CONDITIONAL; }
                let mut label = branch.target;
                for operand in instruction.operands().iter() {
                    match operand {
                        Operand::Label { offset, pc: reading } if label.is_none() && flags & (BRANCH | CALL | RETURN) == 0 => {
                            label = Some(reading.target(pc, *offset, 64));
                        }
                        // Conservative annotation invalidation, not a complete register-effect model.
                        Operand::Reg(register) if !read_only_registers => clobbers |= gpr_mask(register.reg),
                        Operand::Mem(memory) if memory.writeback != exarmo_aarch64::Writeback::None => {
                            clobbers |= gpr_mask(memory.base);
                        }
                        _ => {}
                    }
                }
                if let Some(value) = label { flags |= TARGET; target = value; }
            }
            Err(_) => {
                flags = INVALID;
                clobbers = 0x7fff_ffff;
                write!(&mut sink.text, "dcd\t0x{word:08x}").map_err(|_| "Invalid instruction formatting failed")?;
            }
        }
        let text = sink.text.as_bytes();
        let end = cursor.checked_add(text.len()).ok_or("Decoder text overflow")?;
        if end > output.len() { return Err("Decoder output is too small"); }
        let mnemonic = text.iter().position(|&byte| byte == b'\t').unwrap_or(text.len());
        let row = index * STRIDE;
        for (offset, value) in [(0, word), (4, flags), (16, cursor as u32), (20, text.len() as u32), (24, mnemonic as u32), (28, clobbers)] {
            output[row + offset..row + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        output[row + 8..row + 16].copy_from_slice(&target.to_le_bytes());
        output[cursor..end].copy_from_slice(text);
        cursor = end;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(word: u32, pc: u64) -> (String, u32, u64) {
        let mut out = vec![0; 4096];
        assert_eq!(decode(&word.to_le_bytes(), pc, true, &mut out), Ok(1));
        let read = |n| u32::from_le_bytes(out[n..n + 4].try_into().unwrap());
        let start = read(16) as usize;
        (String::from_utf8(out[start..start + read(20) as usize].to_vec()).unwrap(), read(4), u64::from_le_bytes(out[8..16].try_into().unwrap()))
    }

    #[test]
    fn branches_returns_aliases_and_reserved_words() {
        assert_eq!(one(0xd503201f, 0).0, "nop");
        assert!(one(0xaa0103e0, 0).0.starts_with("mov\tx0, x1"));
        assert!(one(0xa8000400, 0).0.starts_with("stnp\t"));
        assert_eq!(one(0xd37df020, 0).0, "lsl\tx0, x1, #3");
        let (text, flags, target) = one(0x97ffffff, 0x1000);
        assert_eq!(text, "bl\t0xffc");
        assert_eq!(flags & (CALL | TARGET), CALL | TARGET);
        assert_eq!(target, 0xffc);
        assert_ne!(one(0xd65f03c0, 0).1 & RETURN, 0);
        assert_ne!(one(0xffffffff, 0).1 & INVALID, 0);
    }

    #[test]
    fn bounds_endianness_and_many_words() {
        let mut output = vec![0; MAX_BATCH * 512];
        let bytes: Vec<u8> = (0..MAX_BATCH).flat_map(|_| 0xd503201fu32.to_be_bytes()).collect();
        assert_eq!(decode(&bytes, 0x1000, false, &mut output), Ok(MAX_BATCH));
        assert!(decode(&[0; 3], 0, true, &mut output).is_err());
        assert!(decode(&[0; 4], 0, true, &mut [0; STRIDE]).is_err());
        assert_eq!(one(0x17ffffff, 0).2, u64::MAX - 3);
    }

    #[test]
    fn sve_sme_crypto_and_frame_register_spelling() {
        assert!(one(0x2518e3e0, 0).0.starts_with("ptrue\t"));
        assert!(one(0xd503477f, 0).0.starts_with("smstart"));
        assert!(one(0x4e284820, 0).0.starts_with("aese\t"));
        let prologue = one(0xa9bf7bfd, 0).0;
        assert!(prologue.starts_with("stp\tx29, x30,"), "{prologue}");
    }
}
