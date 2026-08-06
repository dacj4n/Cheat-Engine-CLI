//! Small Intel-syntax front end backed exclusively by iced-x86's encoder.

use anyhow::{bail, Context, Result};
use iced_x86::code_asm::*;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AssembledInstruction {
    pub address: String,
    pub instruction: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssemblyResult {
    pub bitness: u32,
    pub origin: String,
    pub bytes: Vec<u8>,
    pub instructions: Vec<AssembledInstruction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadStatement {
    Label(String),
    Instruction(String),
    Data(Vec<u8>),
}

/// Assemble a bounded payload with local labels. Relative branches are encoded
/// against origin zero; because all targets are inside the payload, the
/// displacement remains valid when the complete payload is relocated.
pub fn assemble_labeled_payload(statements: &[PayloadStatement], bitness: u32) -> Result<Vec<u8>> {
    if statements.is_empty() || !matches!(bitness, 32 | 64) {
        bail!("Labeled payload requires instructions and 32/64-bit encoding");
    }
    let mut assembler = CodeAssembler::new(bitness)?;
    let mut labels = std::collections::BTreeMap::new();
    for statement in statements {
        if let PayloadStatement::Label(name) = statement {
            if labels
                .insert(name.to_ascii_lowercase(), assembler.create_label())
                .is_some()
            {
                bail!("Duplicate payload label '{name}'");
            }
        }
    }
    for statement in statements {
        match statement {
            PayloadStatement::Label(name) => {
                let label = labels
                    .get_mut(&name.to_ascii_lowercase())
                    .context("Missing payload label")?;
                assembler.set_label(label)?;
            }
            PayloadStatement::Data(bytes) => assembler.db(bytes)?,
            PayloadStatement::Instruction(source) => {
                let (mnemonic, operand) = source
                    .trim()
                    .split_once(char::is_whitespace)
                    .map_or((source.trim(), ""), |(mnemonic, operand)| {
                        (mnemonic, operand.trim())
                    });
                let key = operand.to_ascii_lowercase();
                if matches!(
                    mnemonic.to_ascii_lowercase().as_str(),
                    "jmp" | "je" | "jz" | "jne" | "jnz"
                ) && labels.contains_key(&key)
                {
                    let label = labels.get(&key).cloned().expect("checked label");
                    match mnemonic.to_ascii_lowercase().as_str() {
                        "jmp" => assembler.jmp(label)?,
                        "je" | "jz" => assembler.je(label)?,
                        "jne" | "jnz" => assembler.jne(label)?,
                        _ => unreachable!(),
                    }
                } else {
                    encode_instruction(&mut assembler, source)?;
                }
            }
        }
    }
    Ok(assembler.assemble(0)?)
}

#[derive(Debug, Clone, Copy)]
enum GeneralRegister {
    R32(AsmRegister32),
    R64(AsmRegister64),
}

#[derive(Debug, Clone, Copy)]
enum VectorRegister {
    Xmm(AsmRegisterXmm),
}

/// Assemble a sequence of instructions at `origin`.
///
/// The accepted syntax is intentionally explicit: general-purpose 32/64-bit
/// registers, integer literals, and the listed simple instructions. iced-x86
/// performs all machine-code encoding and bitness validation.
pub fn assemble_instructions(
    instructions: &[String],
    bitness: u32,
    origin: u64,
) -> Result<AssemblyResult> {
    if instructions.is_empty() {
        bail!("At least one instruction is required");
    }
    if !matches!(bitness, 32 | 64) {
        bail!("Bitness must be 32 or 64");
    }

    let mut current_ip = origin;
    let mut all_bytes = Vec::new();
    let mut assembled = Vec::with_capacity(instructions.len());
    for source in instructions {
        let mut assembler = CodeAssembler::new(bitness)?;
        encode_instruction(&mut assembler, source)
            .with_context(|| format!("Failed to assemble '{source}'"))?;
        let bytes = assembler
            .assemble(current_ip)
            .with_context(|| format!("Failed to encode '{source}' at 0x{current_ip:X}"))?;
        let length = u64::try_from(bytes.len()).context("Instruction length exceeds u64")?;
        assembled.push(AssembledInstruction {
            address: format!("0x{current_ip:X}"),
            instruction: source.trim().to_string(),
            bytes: bytes.clone(),
        });
        all_bytes.extend_from_slice(&bytes);
        current_ip = current_ip
            .checked_add(length)
            .context("Assembly address overflow")?;
    }

    Ok(AssemblyResult {
        bitness,
        origin: format!("0x{origin:X}"),
        bytes: all_bytes,
        instructions: assembled,
    })
}

pub fn assemble_jump(origin: u64, target: u64, bitness: u32) -> Result<Vec<u8>> {
    if !matches!(bitness, 32 | 64) {
        bail!("Bitness must be 32 or 64");
    }
    let mut assembler = CodeAssembler::new(bitness)?;
    assembler.jmp(target)?;
    let bytes = assembler
        .assemble(origin)
        .with_context(|| format!("Jump from 0x{origin:X} to 0x{target:X} is not encodable"))?;
    if !matches!(bytes.as_slice(), [0xEB, _] | [0xE9, _, _, _, _]) {
        bail!("Jump from 0x{origin:X} to 0x{target:X} is outside the direct relative range");
    }
    Ok(bytes)
}

fn encode_instruction(assembler: &mut CodeAssembler, source: &str) -> Result<()> {
    let source = source.trim();
    if source.is_empty() {
        bail!("Instruction cannot be empty");
    }
    let (mnemonic, operands) = source
        .split_once(char::is_whitespace)
        .map_or((source, ""), |(mnemonic, operands)| {
            (mnemonic, operands.trim())
        });
    match mnemonic.to_ascii_lowercase().as_str() {
        "nop" if operands.is_empty() => assembler.nop()?,
        "ret" if operands.is_empty() => assembler.ret()?,
        "int3" if operands.is_empty() => assembler.int3()?,
        "push" => match parse_register(single_operand(operands)?)? {
            GeneralRegister::R32(register) => assembler.push(register)?,
            GeneralRegister::R64(register) => assembler.push(register)?,
        },
        "pop" => match parse_register(single_operand(operands)?)? {
            GeneralRegister::R32(register) => assembler.pop(register)?,
            GeneralRegister::R64(register) => assembler.pop(register)?,
        },
        "inc" => match parse_register(single_operand(operands)?)? {
            GeneralRegister::R32(register) => assembler.inc(register)?,
            GeneralRegister::R64(register) => assembler.inc(register)?,
        },
        "dec" => match parse_register(single_operand(operands)?)? {
            GeneralRegister::R32(register) => assembler.dec(register)?,
            GeneralRegister::R64(register) => assembler.dec(register)?,
        },
        "mov" => encode_mov(assembler, operands)?,
        "movss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Move)?,
        "movsd" => encode_scalar_float(assembler, operands, ScalarFloat::Double, FloatOp::Move)?,
        "add" => encode_arithmetic(assembler, operands, Arithmetic::Add)?,
        "sub" => encode_arithmetic(assembler, operands, Arithmetic::Sub)?,
        "addss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Add)?,
        "subss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Sub)?,
        "mulss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Mul)?,
        "maxss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Max)?,
        "addsd" => encode_scalar_float(assembler, operands, ScalarFloat::Double, FloatOp::Add)?,
        "subsd" => encode_scalar_float(assembler, operands, ScalarFloat::Double, FloatOp::Sub)?,
        "comiss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::Compare)?,
        "ucomiss" => encode_scalar_float(assembler, operands, ScalarFloat::Single, FloatOp::UnorderedCompare)?,
        "xor" => encode_arithmetic(assembler, operands, Arithmetic::Xor)?,
        "cmp" => encode_compare(assembler, operands)?,
        "jmp" => assembler.jmp(parse_u64(single_operand(operands)?)?)?,
        "je" | "jz" => assembler.je(parse_u64(single_operand(operands)?)?)?,
        "jne" | "jnz" => assembler.jne(parse_u64(single_operand(operands)?)?)?,
        _ => bail!(
            "Unsupported instruction syntax. Supported mnemonics: nop, ret, int3, push, pop, inc, dec, mov, movss/movsd, add/sub/xor, addss/subss/mulss/maxss, addsd/subsd, cmp, comiss/ucomiss, jmp, je/jz, jne/jnz"
        ),
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum ScalarFloat {
    Single,
    Double,
}

#[derive(Debug, Clone, Copy)]
enum FloatOp {
    Move,
    Add,
    Sub,
    Mul,
    Max,
    Compare,
    UnorderedCompare,
}

fn encode_scalar_float(
    assembler: &mut CodeAssembler,
    operands: &str,
    width: ScalarFloat,
    operation: FloatOp,
) -> Result<()> {
    let (destination, source) = two_operands(operands)?;
    let destination_vec = parse_vector_register(destination);
    let source_vec = parse_vector_register(source);
    let memory = |value: &str| parse_scalar_memory(value, width);
    if let Ok(dst) = destination_vec {
        if let Ok(src) = source_vec {
            let (VectorRegister::Xmm(dst), VectorRegister::Xmm(src)) = (dst, src);
            return encode_vector_register(assembler, dst, src, width, operation);
        }
        let (base, displacement) = memory(source).context("Expected scalar float memory source")?;
        let VectorRegister::Xmm(dst) = dst;
        return encode_vector_memory(assembler, dst, base, displacement, width, operation);
    }
    if matches!(operation, FloatOp::Move) {
        let (base, displacement) =
            memory(destination).context("Expected scalar float memory destination")?;
        let VectorRegister::Xmm(src) =
            source_vec.context("Move destination must be memory or XMM")?;
        return match (base, width) {
            (GeneralRegister::R32(base), ScalarFloat::Single) => {
                Ok(assembler.movss(dword_ptr(base + displacement), src)?)
            }
            (GeneralRegister::R64(base), ScalarFloat::Single) => {
                Ok(assembler.movss(dword_ptr(base + displacement), src)?)
            }
            (GeneralRegister::R32(base), ScalarFloat::Double) => {
                Ok(assembler.movsd_2(qword_ptr(base + displacement), src)?)
            }
            (GeneralRegister::R64(base), ScalarFloat::Double) => {
                Ok(assembler.movsd_2(qword_ptr(base + displacement), src)?)
            }
        };
    }
    bail!("Scalar float destination must be an XMM register")
}

fn encode_vector_register(
    assembler: &mut CodeAssembler,
    destination: AsmRegisterXmm,
    source: AsmRegisterXmm,
    width: ScalarFloat,
    operation: FloatOp,
) -> Result<()> {
    match (width, operation) {
        (ScalarFloat::Single, FloatOp::Move) => assembler.movss(destination, source)?,
        (ScalarFloat::Double, FloatOp::Move) => assembler.movsd_2(destination, source)?,
        (ScalarFloat::Single, FloatOp::Add) => assembler.addss(destination, source)?,
        (ScalarFloat::Single, FloatOp::Sub) => assembler.subss(destination, source)?,
        (ScalarFloat::Single, FloatOp::Mul) => assembler.mulss(destination, source)?,
        (ScalarFloat::Single, FloatOp::Max) => assembler.maxss(destination, source)?,
        (ScalarFloat::Double, FloatOp::Add) => assembler.addsd(destination, source)?,
        (ScalarFloat::Double, FloatOp::Sub) => assembler.subsd(destination, source)?,
        (ScalarFloat::Single, FloatOp::Compare) => assembler.comiss(destination, source)?,
        (ScalarFloat::Single, FloatOp::UnorderedCompare) => {
            assembler.ucomiss(destination, source)?
        }
        _ => bail!("Unsupported scalar float operation"),
    }
    Ok(())
}

fn encode_vector_memory(
    assembler: &mut CodeAssembler,
    destination: AsmRegisterXmm,
    base: GeneralRegister,
    displacement: i64,
    width: ScalarFloat,
    operation: FloatOp,
) -> Result<()> {
    match (base, width, operation) {
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Move) => {
            assembler.movss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Move) => {
            assembler.movss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Double, FloatOp::Move) => {
            assembler.movsd_2(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Double, FloatOp::Move) => {
            assembler.movsd_2(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Add) => {
            assembler.addss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Add) => {
            assembler.addss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Sub) => {
            assembler.subss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Sub) => {
            assembler.subss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Mul) => {
            assembler.mulss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Mul) => {
            assembler.mulss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Max) => {
            assembler.maxss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Max) => {
            assembler.maxss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Double, FloatOp::Add) => {
            assembler.addsd(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Double, FloatOp::Add) => {
            assembler.addsd(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Double, FloatOp::Sub) => {
            assembler.subsd(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Double, FloatOp::Sub) => {
            assembler.subsd(destination, qword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::Compare) => {
            assembler.comiss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::Compare) => {
            assembler.comiss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R32(base), ScalarFloat::Single, FloatOp::UnorderedCompare) => {
            assembler.ucomiss(destination, dword_ptr(base + displacement))?
        }
        (GeneralRegister::R64(base), ScalarFloat::Single, FloatOp::UnorderedCompare) => {
            assembler.ucomiss(destination, dword_ptr(base + displacement))?
        }
        _ => bail!("Unsupported scalar float memory operation"),
    }
    Ok(())
}

fn encode_compare(assembler: &mut CodeAssembler, operands: &str) -> Result<()> {
    let (destination, source) = two_operands(operands)?;
    let (base, displacement) = parse_dword_memory(destination)?;
    let immediate = i32::try_from(parse_integer(source)?)
        .context("Compare immediate must fit in a signed 32-bit value")?;
    match base {
        GeneralRegister::R32(register) => {
            assembler.cmp(dword_ptr(register + displacement), immediate)?
        }
        GeneralRegister::R64(register) => {
            assembler.cmp(dword_ptr(register + displacement), immediate)?
        }
    }
    Ok(())
}

fn encode_mov(assembler: &mut CodeAssembler, operands: &str) -> Result<()> {
    let (destination, source) = two_operands(operands)?;
    let destination = parse_register(destination)?;
    if let Ok(source_register) = parse_register(source) {
        return match (destination, source_register) {
            (GeneralRegister::R32(dst), GeneralRegister::R32(src)) => Ok(assembler.mov(dst, src)?),
            (GeneralRegister::R64(dst), GeneralRegister::R64(src)) => Ok(assembler.mov(dst, src)?),
            _ => bail!("mov register operands must have the same width"),
        };
    }

    if let Ok((base, displacement)) = parse_dword_memory(source) {
        return match (destination, base) {
            (GeneralRegister::R32(register), GeneralRegister::R32(base)) => {
                assembler.mov(register, dword_ptr(base + displacement))?;
                Ok(())
            }
            (GeneralRegister::R64(register), GeneralRegister::R64(base)) => {
                assembler.mov(register, qword_ptr(base + displacement))?;
                Ok(())
            }
            _ => bail!("mov memory and register operands must have the same width"),
        };
    }
    let immediate = parse_integer(source)?;
    match destination {
        GeneralRegister::R32(register) => {
            let value = u32::try_from(immediate).or_else(|_| {
                i32::try_from(immediate).map(|value| u32::from_ne_bytes(value.to_ne_bytes()))
            })?;
            assembler.mov(register, value)?;
        }
        GeneralRegister::R64(register) => assembler.mov(register, immediate)?,
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum Arithmetic {
    Add,
    Sub,
    Xor,
}

fn encode_arithmetic(
    assembler: &mut CodeAssembler,
    operands: &str,
    operation: Arithmetic,
) -> Result<()> {
    let (destination, source) = two_operands(operands)?;
    let destination = match parse_register(destination) {
        Ok(destination) => destination,
        Err(register_error) => {
            let (base, displacement) =
                parse_dword_memory(destination).map_err(|_| register_error)?;
            if !matches!(operation, Arithmetic::Add) {
                bail!("Only add supports a dword ptr memory destination");
            }
            let immediate = i32::try_from(parse_integer(source)?)
                .context("Arithmetic immediate must fit in a signed 32-bit value")?;
            match base {
                GeneralRegister::R32(register) => {
                    assembler.add(dword_ptr(register + displacement), immediate)?
                }
                GeneralRegister::R64(register) => {
                    assembler.add(dword_ptr(register + displacement), immediate)?
                }
            }
            return Ok(());
        }
    };
    if let Ok(source_register) = parse_register(source) {
        return match (destination, source_register) {
            (GeneralRegister::R32(dst), GeneralRegister::R32(src)) => match operation {
                Arithmetic::Add => Ok(assembler.add(dst, src)?),
                Arithmetic::Sub => Ok(assembler.sub(dst, src)?),
                Arithmetic::Xor => Ok(assembler.xor(dst, src)?),
            },
            (GeneralRegister::R64(dst), GeneralRegister::R64(src)) => match operation {
                Arithmetic::Add => Ok(assembler.add(dst, src)?),
                Arithmetic::Sub => Ok(assembler.sub(dst, src)?),
                Arithmetic::Xor => Ok(assembler.xor(dst, src)?),
            },
            _ => bail!("register operands must have the same width"),
        };
    }

    let immediate = i32::try_from(parse_integer(source)?)
        .context("Arithmetic immediate must fit in a signed 32-bit value")?;
    match destination {
        GeneralRegister::R32(register) => match operation {
            Arithmetic::Add => assembler.add(register, immediate)?,
            Arithmetic::Sub => assembler.sub(register, immediate)?,
            Arithmetic::Xor => assembler.xor(register, immediate)?,
        },
        GeneralRegister::R64(register) => match operation {
            Arithmetic::Add => assembler.add(register, immediate)?,
            Arithmetic::Sub => assembler.sub(register, immediate)?,
            Arithmetic::Xor => assembler.xor(register, immediate)?,
        },
    }
    Ok(())
}

/// Validate the deliberately narrow instruction payload accepted by executable
/// canonical code-cave scripts. General Auto Assembler instruction blocks remain
/// check-only.
pub fn validate_code_cave_payload(source: &str) -> Result<()> {
    let source = source.trim();
    let (mnemonic, operands) = source
        .split_once(char::is_whitespace)
        .map_or((source, ""), |(mnemonic, operands)| {
            (mnemonic, operands.trim())
        });
    match mnemonic.to_ascii_lowercase().as_str() {
        "nop" if operands.is_empty() => {}
        "add" => {
            let (destination, source) = two_operands(operands)?;
            parse_dword_memory(destination)
                .context("Executable code-cave add destination must be dword ptr [BASE+DISP]")?;
            i32::try_from(parse_integer(source)?)
                .context("Executable code-cave add immediate must fit in a signed 32-bit value")?;
        }
        "cmp" => {
            let (destination, source) = two_operands(operands)?;
            parse_dword_memory(destination)
                .context("Executable code-cave cmp destination must be dword ptr [BASE+DISP]")?;
            i32::try_from(parse_integer(source)?)
                .context("Executable code-cave cmp immediate must fit in a signed 32-bit value")?;
        }
        "mov" => {
            let (destination, source) = two_operands(operands)?;
            if !matches!(parse_register(destination)?, GeneralRegister::R32(_)) {
                bail!("Executable code-cave mov destination must be a 32-bit register");
            }
            parse_dword_memory(source)
                .context("Executable code-cave mov source must be dword ptr [BASE+DISP]")?;
        }
        "movss" | "movsd" | "addss" | "subss" | "mulss" | "maxss" | "addsd" | "subsd"
        | "comiss" | "ucomiss" => {
            // Validate the same scalar SSE forms accepted by the assembler,
            // but keep the executable gate limited to XMM plus one base+disp.
            let (destination, source) = two_operands(operands)?;
            let operation = mnemonic.to_ascii_lowercase();
            let width = if matches!(operation.as_str(), "movsd" | "addsd" | "subsd") {
                ScalarFloat::Double
            } else {
                ScalarFloat::Single
            };
            let destination_vec = parse_vector_register(destination);
            let source_vec = parse_vector_register(source);
            if destination_vec.is_ok() {
                if source_vec.is_err() {
                    parse_scalar_memory(source, width)
                        .context("Executable scalar SSE source must be [BASE+DISP]")?;
                }
            } else if operation == "movss" || operation == "movsd" {
                parse_scalar_memory(destination, width)
                    .context("Executable scalar SSE destination must be [BASE+DISP]")?;
                if source_vec.is_err() {
                    bail!("Executable scalar SSE store source must be an XMM register");
                }
            } else {
                bail!("Executable scalar SSE destination must be an XMM register");
            }
        }
        _ => bail!(
            "Executable code-cave instruction payload must use bounded add/cmp/mov or scalar SSE"
        ),
    }
    Ok(())
}

fn parse_dword_memory(value: &str) -> Result<(GeneralRegister, i64)> {
    parse_scalar_memory(value, ScalarFloat::Single)
}

fn parse_scalar_memory(value: &str, width: ScalarFloat) -> Result<(GeneralRegister, i64)> {
    let compact = value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let prefix = match width {
        ScalarFloat::Single => "dwordptr[",
        ScalarFloat::Double => "qwordptr[",
    };
    let register = compact
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(']'))
        .context("Expected scalar float memory [BASE_REGISTER+DISPLACEMENT]")?;
    if let Ok(base) = parse_register(register) {
        return Ok((base, 0));
    }
    let (base, displacement, negative) = if let Some((base, value)) = register.split_once('+') {
        (base, value, false)
    } else if let Some((base, value)) = register.rsplit_once('-') {
        (base, value, true)
    } else {
        bail!("Expected one base register and displacement");
    };
    let displacement = parse_integer(displacement)?;
    let displacement = if negative {
        -displacement
    } else {
        displacement
    };
    Ok((parse_register(base)?, displacement))
}

fn single_operand(operands: &str) -> Result<&str> {
    if operands.is_empty() || operands.contains(',') {
        bail!("Expected exactly one operand");
    }
    Ok(operands)
}

fn two_operands(operands: &str) -> Result<(&str, &str)> {
    let mut parts = operands.split(',').map(str::trim);
    let first = parts.next().filter(|part| !part.is_empty());
    let second = parts.next().filter(|part| !part.is_empty());
    if first.is_none() || second.is_none() || parts.next().is_some() {
        bail!("Expected exactly two comma-separated operands");
    }
    Ok((first.expect("checked"), second.expect("checked")))
}

fn parse_register(value: &str) -> Result<GeneralRegister> {
    let register = match value.trim().to_ascii_lowercase().as_str() {
        "eax" => GeneralRegister::R32(eax),
        "ecx" => GeneralRegister::R32(ecx),
        "edx" => GeneralRegister::R32(edx),
        "ebx" => GeneralRegister::R32(ebx),
        "esp" => GeneralRegister::R32(esp),
        "ebp" => GeneralRegister::R32(ebp),
        "esi" => GeneralRegister::R32(esi),
        "edi" => GeneralRegister::R32(edi),
        "r8d" => GeneralRegister::R32(r8d),
        "r9d" => GeneralRegister::R32(r9d),
        "r10d" => GeneralRegister::R32(r10d),
        "r11d" => GeneralRegister::R32(r11d),
        "r12d" => GeneralRegister::R32(r12d),
        "r13d" => GeneralRegister::R32(r13d),
        "r14d" => GeneralRegister::R32(r14d),
        "r15d" => GeneralRegister::R32(r15d),
        "rax" => GeneralRegister::R64(rax),
        "rcx" => GeneralRegister::R64(rcx),
        "rdx" => GeneralRegister::R64(rdx),
        "rbx" => GeneralRegister::R64(rbx),
        "rsp" => GeneralRegister::R64(rsp),
        "rbp" => GeneralRegister::R64(rbp),
        "rsi" => GeneralRegister::R64(rsi),
        "rdi" => GeneralRegister::R64(rdi),
        "r8" => GeneralRegister::R64(r8),
        "r9" => GeneralRegister::R64(r9),
        "r10" => GeneralRegister::R64(r10),
        "r11" => GeneralRegister::R64(r11),
        "r12" => GeneralRegister::R64(r12),
        "r13" => GeneralRegister::R64(r13),
        "r14" => GeneralRegister::R64(r14),
        "r15" => GeneralRegister::R64(r15),
        _ => bail!("Unknown or unsupported register '{value}'; use a 32-bit or 64-bit general-purpose register"),
    };
    Ok(register)
}

fn parse_vector_register(value: &str) -> Result<VectorRegister> {
    let register = match value.trim().to_ascii_lowercase().as_str() {
        "xmm0" => xmm0,
        "xmm1" => xmm1,
        "xmm2" => xmm2,
        "xmm3" => xmm3,
        "xmm4" => xmm4,
        "xmm5" => xmm5,
        "xmm6" => xmm6,
        "xmm7" => xmm7,
        "xmm8" => xmm8,
        "xmm9" => xmm9,
        "xmm10" => xmm10,
        "xmm11" => xmm11,
        "xmm12" => xmm12,
        "xmm13" => xmm13,
        "xmm14" => xmm14,
        "xmm15" => xmm15,
        _ => bail!("Unknown or unsupported vector register '{value}'"),
    };
    Ok(VectorRegister::Xmm(register))
}

fn parse_integer(value: &str) -> Result<i64> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("-0x")
        .or_else(|| value.strip_prefix("-0X"))
    {
        let magnitude = i64::from_str_radix(hex, 16).context("Invalid hexadecimal integer")?;
        return magnitude
            .checked_neg()
            .context("Integer is below i64 range");
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return i64::from_str_radix(hex, 16).context("Hexadecimal integer exceeds i64 range");
    }
    value.parse::<i64>().context("Invalid decimal integer")
}

fn parse_u64(value: &str) -> Result<u64> {
    let value = value.trim();
    if value.starts_with('-') {
        bail!("Address cannot be negative");
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).context("Invalid hexadecimal address")
    } else {
        value.parse::<u64>().context("Invalid decimal address")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assemble(source: &str, bitness: u32, origin: u64) -> Vec<u8> {
        assemble_instructions(&[source.to_string()], bitness, origin)
            .unwrap()
            .bytes
    }

    #[test]
    fn basic_instructions_use_iced_encoder() {
        assert_eq!(assemble("nop", 64, 0), vec![0x90]);
        assert_eq!(assemble("ret", 64, 0), vec![0xC3]);
        assert_eq!(assemble("int3", 64, 0), vec![0xCC]);
        assert_eq!(
            assemble("add dword ptr [rcx],2", 64, 0),
            vec![0x83, 0x01, 0x02]
        );
        assert_eq!(
            assemble("add dword ptr [ecx],2", 32, 0),
            vec![0x83, 0x01, 0x02]
        );
        assert!(assemble_instructions(&["sub dword ptr [rcx],2".into()], 64, 0).is_err());
    }

    #[test]
    fn scalar_float_instructions_use_xmm_registers_and_memory_operands() {
        assert_eq!(
            assemble("movss xmm0, dword ptr [rcx+4]", 64, 0),
            vec![0xF3, 0x0F, 0x10, 0x41, 0x04]
        );
        assert_eq!(
            assemble("subss xmm0, xmm1", 64, 0),
            vec![0xF3, 0x0F, 0x5C, 0xC1]
        );
        assert_eq!(
            assemble("movss dword ptr [rcx+4], xmm0", 64, 0),
            vec![0xF3, 0x0F, 0x11, 0x41, 0x04]
        );
        assert_eq!(
            assemble("maxss xmm0, dword ptr [rcx+4]", 64, 0),
            vec![0xF3, 0x0F, 0x5F, 0x41, 0x04]
        );
        assert!(assemble_instructions(&["movss eax, xmm0".into()], 64, 0).is_err());
    }

    #[test]
    fn instruction_lists_preserve_origin_and_order() {
        let result = assemble_instructions(
            &[
                "push rax".into(),
                "add dword ptr [rcx+4],2".into(),
                "pop rax".into(),
            ],
            64,
            0x1400,
        )
        .unwrap();
        assert_eq!(result.origin, "0x1400");
        assert_eq!(result.instructions.len(), 3);
        assert_eq!(result.instructions[0].address, "0x1400");
        assert_eq!(result.instructions[1].address, "0x1401");
        assert_eq!(result.instructions[2].address, "0x1405");
        assert_eq!(result.bytes, vec![0x50, 0x83, 0x41, 0x04, 0x02, 0x58]);
    }

    #[test]
    fn compare_supports_bounded_base_displacement() {
        let result = assemble_instructions(
            &["cmp dword ptr [rcx+4],1".into(), "jne 0x100".into()],
            64,
            0,
        )
        .unwrap();
        assert_eq!(&result.bytes[..4], &[0x83, 0x79, 0x04, 0x01]);
    }

    #[test]
    fn decimal_immediate_is_not_parsed_as_hex() {
        assert_eq!(assemble("mov eax, 42", 32, 0), vec![0xB8, 42, 0, 0, 0]);
    }

    #[test]
    fn extended_push_contains_prefix_and_opcode() {
        assert_eq!(assemble("push r8", 64, 0), vec![0x41, 0x50]);
        assert_eq!(assemble("pop r15", 64, 0), vec![0x41, 0x5F]);
    }

    #[test]
    fn relative_jump_uses_supplied_origin() {
        assert_eq!(assemble("jmp 0x1010", 64, 0x1000), vec![0xEB, 0x0E]);
    }

    #[test]
    fn patch_jump_is_encoded_by_iced_and_rejects_unreachable_target() {
        let bytes = assemble_jump(0x1000, 0x2000, 64).unwrap();
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= 5);
        assert!(assemble_jump(0x1000, 0x1_0000_0000, 64).is_err());
    }

    #[test]
    fn unsupported_instruction_fails_whole_operation() {
        let result = assemble_instructions(&["nop".into(), "ud2x".into()], 64, 0);
        assert!(result.is_err());
    }
}
