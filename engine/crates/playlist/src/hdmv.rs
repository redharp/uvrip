//! Clean-room Blu-ray `index.bdmv` / `MovieObject.bdmv` binary parsers,
//! synthetic binary encoders, and bounded HDMV navigation VM with explicit
//! per-register and control-flow `RND` taint propagation.

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const INDX_MAGIC: &[u8; 4] = b"INDX";
const MOBJ_MAGIC: &[u8; 4] = b"MOBJ";
const BDMV_HEADER_LEN: usize = 40;
const APP_INFO_BDMV_LEN: usize = 38;
const INDEX_OBJECT_LEN: usize = 12;
const HDMV_CMD_LEN: usize = 12;
const GPR_COUNT: usize = 4096;
const GPR_TAINT_WORDS: usize = GPR_COUNT / 64;
const PSR_COUNT: usize = 128;
const MAX_CALL_DEPTH: usize = 16;
const MAX_PLAYLIST_ID: u32 = 99_999;

const GRP_BRANCH: u8 = 0;
const GRP_COMPARE: u8 = 1;
const GRP_SET: u8 = 2;

const BRANCH_SUB_GOTO: u8 = 0;
const BRANCH_SUB_JUMP: u8 = 1;
const BRANCH_SUB_PLAY: u8 = 2;

const SET_SUB_ALU: u8 = 0;
const SET_SUB_SYSTEM: u8 = 1;

const GOTO_NOP: u8 = 0x0;
const GOTO_GOTO: u8 = 0x1;
const GOTO_BREAK: u8 = 0x2;

const JUMP_OBJECT: u8 = 0x0;
const JUMP_TITLE: u8 = 0x1;
const CALL_OBJECT: u8 = 0x2;
const CALL_TITLE: u8 = 0x3;
const JUMP_RESUME: u8 = 0x4;

const PLAY_PL: u8 = 0x0;
const PLAY_PL_PI: u8 = 0x1;
const PLAY_PL_MK: u8 = 0x2;
const PLAY_TERMINATE_PL: u8 = 0x3;

const SET_MOVE: u8 = 0x01;
const SET_SWAP: u8 = 0x02;
const SET_ADD: u8 = 0x03;
const SET_SUB: u8 = 0x04;
const SET_MUL: u8 = 0x05;
const SET_DIV: u8 = 0x06;
const SET_MOD: u8 = 0x07;
const SET_RND: u8 = 0x08;
const SET_AND: u8 = 0x09;
const SET_OR: u8 = 0x0A;
const SET_XOR: u8 = 0x0B;
const SET_BITSET: u8 = 0x0C;
const SET_BITCLR: u8 = 0x0D;
const SET_SHL: u8 = 0x0E;
const SET_SHR: u8 = 0x0F;

const SETSYS_SET_STREAM: u8 = 0x01;

/// Supported BDMV header version tags (`0100`, `0200`, `0300`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BdmvVersion {
    V0100,
    #[default]
    V0200,
    V0300,
}

impl BdmvVersion {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"0100" => Some(Self::V0100),
            b"0200" => Some(Self::V0200),
            b"0300" => Some(Self::V0300),
            _ => None,
        }
    }

    const fn as_bytes(self) -> &'static [u8; 4] {
        match self {
            Self::V0100 => b"0100",
            Self::V0200 => b"0200",
            Self::V0300 => b"0300",
        }
    }
}

/// Errors raised while parsing or encoding `index.bdmv` / `MovieObject.bdmv`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HdmvError {
    #[error("buffer too short for {context}: expected at least {expected} bytes, got {actual}")]
    Truncated {
        context: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("invalid {file_kind} magic header")]
    InvalidMagic { file_kind: &'static str },
    #[error("unsupported {file_kind} version tag")]
    UnsupportedVersion { file_kind: &'static str },
    #[error("invalid section offset or length in {context}")]
    InvalidSectionBounds { context: &'static str },
    #[error("invalid index object type {object_type} in {context}")]
    InvalidObjectType {
        context: &'static str,
        object_type: u8,
    },
    #[error("invalid BD-J object name in {context}: must be 5 printable ASCII bytes")]
    InvalidBdjObjectName { context: &'static str },
    #[error("too many items to encode in {context}: {count} exceeds u16::MAX")]
    CountOverflow { context: &'static str, count: usize },
}

/// Object target referenced by `FirstPlayback`, `TopMenu`, or a `Title` row in `index.bdmv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "object_type", rename_all = "snake_case")]
pub enum IndexObjectRef {
    Hdmv {
        playback_type: u8,
        object_id: u16,
    },
    Bdj {
        playback_type: u8,
        /// 5-character BDJO identifier (e.g. `"00000"`).
        name: String,
    },
}

impl IndexObjectRef {
    /// Convenience constructor for a movie HDMV object reference.
    #[must_use]
    pub const fn hdmv(object_id: u16) -> Self {
        Self::Hdmv {
            playback_type: 0,
            object_id,
        }
    }

    /// Convenience constructor for a movie BD-J object reference.
    #[must_use]
    pub fn bdj(name: impl Into<String>) -> Self {
        Self::Bdj {
            playback_type: 2,
            name: name.into(),
        }
    }
}

/// Single entry inside the `index.bdmv` title table (1-indexed in HDMV `JumpTitle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexTitleEntry {
    pub access_type: u8,
    pub target: IndexObjectRef,
}

/// Parsed Blu-ray `BDMV/index.bdmv` structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexBdmv {
    pub version: BdmvVersion,
    pub first_playback: IndexObjectRef,
    pub top_menu: IndexObjectRef,
    pub titles: Vec<IndexTitleEntry>,
}

/// HDMV register identifier (4096 GPRs or 128 PSRs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HdmvReg {
    Gpr(u16),
    Psr(u8),
}

impl HdmvReg {
    #[must_use]
    pub const fn encode(self) -> u32 {
        match self {
            Self::Gpr(idx) => (idx as u32) & 0x0FFF,
            Self::Psr(idx) => 0x8000_0000 | ((idx as u32) & 0x007F),
        }
    }

    #[must_use]
    pub const fn decode(raw: u32) -> Self {
        if (raw & 0x8000_0000) != 0 {
            Self::Psr((raw & 0x007F) as u8)
        } else {
            Self::Gpr((raw & 0x0FFF) as u16)
        }
    }
}

/// Immediate or register operand for an HDMV instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HdmvOperand {
    Immediate(u32),
    Register(HdmvReg),
}

impl HdmvOperand {
    const fn to_raw_and_flag(self) -> (u32, bool) {
        match self {
            Self::Immediate(value) => (value, true),
            Self::Register(reg) => (reg.encode(), false),
        }
    }
}

/// HDMV `Compare` predicate opcode (`cmp_opt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CompareOp {
    BitwiseCheck = 0x1,
    Eq = 0x2,
    Ne = 0x3,
    Ge = 0x4,
    Gt = 0x5,
    Le = 0x6,
    Lt = 0x7,
}

impl CompareOp {
    const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0x1 => Some(Self::BitwiseCheck),
            0x2 => Some(Self::Eq),
            0x3 => Some(Self::Ne),
            0x4 => Some(Self::Ge),
            0x5 => Some(Self::Gt),
            0x6 => Some(Self::Le),
            0x7 => Some(Self::Lt),
            _ => None,
        }
    }

    const fn eval(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::BitwiseCheck => (lhs & !rhs) == 0,
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Ge => lhs >= rhs,
            Self::Gt => lhs > rhs,
            Self::Le => lhs <= rhs,
            Self::Lt => lhs < rhs,
        }
    }
}

/// Raw 12-byte HDMV navigation command from `MovieObject.bdmv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdmvCommand {
    pub opcode: u32,
    pub dst: u32,
    pub src: u32,
}

impl HdmvCommand {
    /// Decodes a 12-byte big-endian HDMV command.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HDMV_CMD_LEN]) -> Self {
        Self {
            opcode: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            dst: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            src: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        }
    }

    /// Encodes this command into its 12-byte big-endian BD-ROM wire representation.
    #[must_use]
    pub fn to_bytes(self) -> [u8; HDMV_CMD_LEN] {
        let mut out = [0u8; HDMV_CMD_LEN];
        out[0..4].copy_from_slice(&self.opcode.to_be_bytes());
        out[4..8].copy_from_slice(&self.dst.to_be_bytes());
        out[8..12].copy_from_slice(&self.src.to_be_bytes());
        out
    }

    const fn pack_branch(
        op_cnt: u8,
        sub_grp: u8,
        imm_op1: bool,
        imm_op2: bool,
        branch_opt: u8,
    ) -> u32 {
        (((op_cnt & 0x07) as u32) << 29)
            | ((GRP_BRANCH as u32) << 27)
            | (((sub_grp & 0x07) as u32) << 24)
            | ((imm_op1 as u32) << 23)
            | ((imm_op2 as u32) << 22)
            | (((branch_opt & 0x0F) as u32) << 16)
    }

    const fn pack_compare(imm_op1: bool, imm_op2: bool, cmp_opt: u8) -> u32 {
        (2u32 << 29)
            | ((GRP_COMPARE as u32) << 27)
            | ((imm_op1 as u32) << 23)
            | ((imm_op2 as u32) << 22)
            | (((cmp_opt & 0x0F) as u32) << 8)
    }

    const fn pack_set(sub_grp: u8, imm_op1: bool, imm_op2: bool, set_opt: u8) -> u32 {
        (2u32 << 29)
            | ((GRP_SET as u32) << 27)
            | (((sub_grp & 0x07) as u32) << 24)
            | ((imm_op1 as u32) << 23)
            | ((imm_op2 as u32) << 22)
            | ((set_opt & 0x1F) as u32)
    }

    #[must_use]
    pub const fn grp(self) -> u8 {
        ((self.opcode >> 27) & 0x03) as u8
    }

    #[must_use]
    pub const fn sub_grp(self) -> u8 {
        ((self.opcode >> 24) & 0x07) as u8
    }

    #[must_use]
    pub const fn imm_op1(self) -> bool {
        ((self.opcode >> 23) & 0x01) != 0
    }

    #[must_use]
    pub const fn imm_op2(self) -> bool {
        ((self.opcode >> 22) & 0x01) != 0
    }

    #[must_use]
    pub const fn branch_opt(self) -> u8 {
        ((self.opcode >> 16) & 0x0F) as u8
    }

    #[must_use]
    pub const fn cmp_opt(self) -> u8 {
        ((self.opcode >> 8) & 0x0F) as u8
    }

    #[must_use]
    pub const fn set_opt(self) -> u8 {
        (self.opcode & 0x1F) as u8
    }

    #[must_use]
    pub const fn nop() -> Self {
        Self {
            opcode: Self::pack_branch(0, BRANCH_SUB_GOTO, false, false, GOTO_NOP),
            dst: 0,
            src: 0,
        }
    }

    #[must_use]
    pub const fn goto(target_pc: u32) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_GOTO, true, false, GOTO_GOTO),
            dst: target_pc,
            src: 0,
        }
    }

    #[must_use]
    pub const fn break_cmd() -> Self {
        Self {
            opcode: Self::pack_branch(0, BRANCH_SUB_GOTO, false, false, GOTO_BREAK),
            dst: 0,
            src: 0,
        }
    }

    #[must_use]
    pub const fn jump_object(object_id: u16) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_JUMP, true, false, JUMP_OBJECT),
            dst: object_id as u32,
            src: 0,
        }
    }

    #[must_use]
    pub const fn jump_title(title_id: u16) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_JUMP, true, false, JUMP_TITLE),
            dst: title_id as u32,
            src: 0,
        }
    }

    #[must_use]
    pub const fn call_object(object_id: u16) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_JUMP, true, false, CALL_OBJECT),
            dst: object_id as u32,
            src: 0,
        }
    }

    #[must_use]
    pub const fn call_title(title_id: u16) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_JUMP, true, false, CALL_TITLE),
            dst: title_id as u32,
            src: 0,
        }
    }

    #[must_use]
    pub const fn resume() -> Self {
        Self {
            opcode: Self::pack_branch(0, BRANCH_SUB_JUMP, false, false, JUMP_RESUME),
            dst: 0,
            src: 0,
        }
    }

    #[must_use]
    pub const fn play_pl(playlist_id: u32) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_PLAY, true, false, PLAY_PL),
            dst: playlist_id,
            src: 0,
        }
    }

    #[must_use]
    pub const fn play_pl_reg(reg: HdmvReg) -> Self {
        Self {
            opcode: Self::pack_branch(1, BRANCH_SUB_PLAY, false, false, PLAY_PL),
            dst: reg.encode(),
            src: 0,
        }
    }

    #[must_use]
    pub const fn play_pl_pi(playlist: HdmvOperand, play_item: HdmvOperand) -> Self {
        let (dst, imm1) = playlist.to_raw_and_flag();
        let (src, imm2) = play_item.to_raw_and_flag();
        Self {
            opcode: Self::pack_branch(2, BRANCH_SUB_PLAY, imm1, imm2, PLAY_PL_PI),
            dst,
            src,
        }
    }

    #[must_use]
    pub const fn compare(op: CompareOp, lhs: HdmvOperand, rhs: HdmvOperand) -> Self {
        let (dst, imm1) = lhs.to_raw_and_flag();
        let (src, imm2) = rhs.to_raw_and_flag();
        Self {
            opcode: Self::pack_compare(imm1, imm2, op as u8),
            dst,
            src,
        }
    }

    const fn set_alu(set_opt: u8, dst_gpr: u16, src: HdmvOperand) -> Self {
        let (src_raw, imm2) = src.to_raw_and_flag();
        Self {
            opcode: Self::pack_set(SET_SUB_ALU, false, imm2, set_opt),
            dst: HdmvReg::Gpr(dst_gpr).encode(),
            src: src_raw,
        }
    }

    #[must_use]
    pub const fn move_op(dst_gpr: u16, src: HdmvOperand) -> Self {
        Self::set_alu(SET_MOVE, dst_gpr, src)
    }

    #[must_use]
    pub const fn add_op(dst_gpr: u16, src: HdmvOperand) -> Self {
        Self::set_alu(SET_ADD, dst_gpr, src)
    }

    #[must_use]
    pub const fn sub_op(dst_gpr: u16, src: HdmvOperand) -> Self {
        Self::set_alu(SET_SUB, dst_gpr, src)
    }

    #[must_use]
    pub const fn and_op(dst_gpr: u16, src: HdmvOperand) -> Self {
        Self::set_alu(SET_AND, dst_gpr, src)
    }

    #[must_use]
    pub const fn or_op(dst_gpr: u16, src: HdmvOperand) -> Self {
        Self::set_alu(SET_OR, dst_gpr, src)
    }

    #[must_use]
    pub const fn rnd_op(dst_gpr: u16, max_val: HdmvOperand) -> Self {
        Self::set_alu(SET_RND, dst_gpr, max_val)
    }

    #[must_use]
    pub const fn set_stream(dst: HdmvOperand, src: HdmvOperand) -> Self {
        let (dst_raw, imm1) = dst.to_raw_and_flag();
        let (src_raw, imm2) = src.to_raw_and_flag();
        Self {
            opcode: Self::pack_set(SET_SUB_SYSTEM, imm1, imm2, SETSYS_SET_STREAM),
            dst: dst_raw,
            src: src_raw,
        }
    }
}

/// Single `MovieObject` inside `MovieObject.bdmv`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MovieObject {
    pub resume_intention: bool,
    pub menu_call_mask: bool,
    pub title_search_mask: bool,
    pub commands: Vec<HdmvCommand>,
}

/// Parsed Blu-ray `BDMV/MovieObject.bdmv` structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovieObjectBdmv {
    pub version: BdmvVersion,
    pub objects: Vec<MovieObject>,
}

fn read_u16_be(data: &[u8], offset: usize, context: &'static str) -> Result<u16, HdmvError> {
    let slice = data.get(offset..offset + 2).ok_or(HdmvError::Truncated {
        context,
        expected: offset + 2,
        actual: data.len(),
    })?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(data: &[u8], offset: usize, context: &'static str) -> Result<u32, HdmvError> {
    let slice = data.get(offset..offset + 4).ok_or(HdmvError::Truncated {
        context,
        expected: offset + 4,
        actual: data.len(),
    })?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_index_object(
    slice: &[u8],
    context: &'static str,
) -> Result<(u8, IndexObjectRef), HdmvError> {
    if slice.len() < INDEX_OBJECT_LEN {
        return Err(HdmvError::Truncated {
            context,
            expected: INDEX_OBJECT_LEN,
            actual: slice.len(),
        });
    }
    let object_type = (slice[0] >> 6) & 0x03;
    let access_type = (slice[0] >> 4) & 0x03;
    let playback_type = (slice[4] >> 6) & 0x03;

    let target = match object_type {
        1 => {
            let object_id = u16::from_be_bytes([slice[6], slice[7]]);
            IndexObjectRef::Hdmv {
                playback_type,
                object_id,
            }
        }
        2 => {
            let name_bytes = &slice[6..11];
            if !name_bytes
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' ')
            {
                return Err(HdmvError::InvalidBdjObjectName { context });
            }
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            IndexObjectRef::Bdj {
                playback_type,
                name,
            }
        }
        other => {
            return Err(HdmvError::InvalidObjectType {
                context,
                object_type: other,
            });
        }
    };

    Ok((access_type, target))
}

fn encode_index_object(
    access_type: u8,
    target: &IndexObjectRef,
    context: &'static str,
) -> Result<[u8; INDEX_OBJECT_LEN], HdmvError> {
    let mut out = [0u8; INDEX_OBJECT_LEN];
    match target {
        IndexObjectRef::Hdmv {
            playback_type,
            object_id,
        } => {
            out[0] = (1 << 6) | ((access_type & 0x03) << 4);
            out[4] = (playback_type & 0x03) << 6;
            out[6..8].copy_from_slice(&object_id.to_be_bytes());
        }
        IndexObjectRef::Bdj {
            playback_type,
            name,
        } => {
            let bytes = name.as_bytes();
            if bytes.len() != 5 || !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                return Err(HdmvError::InvalidBdjObjectName { context });
            }
            out[0] = (2 << 6) | ((access_type & 0x03) << 4);
            out[4] = (playback_type & 0x03) << 6;
            out[6..11].copy_from_slice(bytes);
        }
    }
    Ok(out)
}

/// Parses a Blu-ray `index.bdmv` binary buffer (`INDX0100`/`0200`/`0300`).
pub fn parse_index_bdmv(data: &[u8]) -> Result<IndexBdmv, HdmvError> {
    if data.len() < BDMV_HEADER_LEN {
        return Err(HdmvError::Truncated {
            context: "index.bdmv header",
            expected: BDMV_HEADER_LEN,
            actual: data.len(),
        });
    }
    if &data[0..4] != INDX_MAGIC {
        return Err(HdmvError::InvalidMagic {
            file_kind: "index.bdmv",
        });
    }
    let version = BdmvVersion::from_bytes(&data[4..8]).ok_or(HdmvError::UnsupportedVersion {
        file_kind: "index.bdmv",
    })?;

    let indexes_start = read_u32_be(data, 8, "index.bdmv indexes_start_address")? as usize;
    if indexes_start < BDMV_HEADER_LEN
        || indexes_start.checked_add(4).is_none_or(|e| e > data.len())
    {
        return Err(HdmvError::InvalidSectionBounds {
            context: "index.bdmv indexes_start_address",
        });
    }

    let section_len = read_u32_be(data, indexes_start, "index.bdmv section length")? as usize;
    let body_start = indexes_start + 4;
    let body_end = body_start
        .checked_add(section_len)
        .ok_or(HdmvError::InvalidSectionBounds {
            context: "index.bdmv section end",
        })?;
    if body_end > data.len() || section_len < 26 {
        return Err(HdmvError::InvalidSectionBounds {
            context: "index.bdmv section body",
        });
    }

    let body = &data[body_start..body_end];
    let (_, first_playback) = parse_index_object(&body[0..12], "index.bdmv FirstPlayback")?;
    let (_, top_menu) = parse_index_object(&body[12..24], "index.bdmv TopMenu")?;
    let num_titles = usize::from(u16::from_be_bytes([body[24], body[25]]));
    let required_len = 26usize
        .checked_add(num_titles.saturating_mul(INDEX_OBJECT_LEN))
        .ok_or(HdmvError::InvalidSectionBounds {
            context: "index.bdmv title table",
        })?;
    if required_len > body.len() {
        return Err(HdmvError::Truncated {
            context: "index.bdmv title table",
            expected: required_len,
            actual: body.len(),
        });
    }

    let mut titles = Vec::with_capacity(num_titles);
    for idx in 0..num_titles {
        let start = 26 + idx * INDEX_OBJECT_LEN;
        let (access_type, target) =
            parse_index_object(&body[start..start + INDEX_OBJECT_LEN], "index.bdmv Title")?;
        titles.push(IndexTitleEntry {
            access_type,
            target,
        });
    }

    Ok(IndexBdmv {
        version,
        first_playback,
        top_menu,
        titles,
    })
}

/// Encodes an `IndexBdmv` structure into a compliant binary `index.bdmv` buffer.
pub fn encode_index_bdmv(index: &IndexBdmv) -> Result<Vec<u8>, HdmvError> {
    let num_titles = u16::try_from(index.titles.len()).map_err(|_| HdmvError::CountOverflow {
        context: "index.bdmv titles",
        count: index.titles.len(),
    })?;

    let indexes_start = (BDMV_HEADER_LEN + APP_INFO_BDMV_LEN) as u32;
    let body_len = 26 + index.titles.len() * INDEX_OBJECT_LEN;
    let body_len_u32 = u32::try_from(body_len).map_err(|_| HdmvError::InvalidSectionBounds {
        context: "index.bdmv body length",
    })?;

    let mut out = Vec::with_capacity(BDMV_HEADER_LEN + APP_INFO_BDMV_LEN + 4 + body_len);
    out.extend_from_slice(INDX_MAGIC);
    out.extend_from_slice(index.version.as_bytes());
    out.extend_from_slice(&indexes_start.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.resize(BDMV_HEADER_LEN, 0);

    // Standard 38-byte AppInfoBDMV block (4-byte length = 34 + 34 payload bytes).
    out.extend_from_slice(&34u32.to_be_bytes());
    out.resize(BDMV_HEADER_LEN + APP_INFO_BDMV_LEN, 0);

    out.extend_from_slice(&body_len_u32.to_be_bytes());
    out.extend_from_slice(&encode_index_object(
        0,
        &index.first_playback,
        "index.bdmv FirstPlayback",
    )?);
    out.extend_from_slice(&encode_index_object(
        0,
        &index.top_menu,
        "index.bdmv TopMenu",
    )?);
    out.extend_from_slice(&num_titles.to_be_bytes());
    for entry in &index.titles {
        out.extend_from_slice(&encode_index_object(
            entry.access_type,
            &entry.target,
            "index.bdmv Title",
        )?);
    }

    Ok(out)
}

/// Parses a Blu-ray `MovieObject.bdmv` binary buffer (`MOBJ0100`/`0200`/`0300`).
pub fn parse_movie_object_bdmv(data: &[u8]) -> Result<MovieObjectBdmv, HdmvError> {
    if data.len() < BDMV_HEADER_LEN + 4 {
        return Err(HdmvError::Truncated {
            context: "MovieObject.bdmv header",
            expected: BDMV_HEADER_LEN + 4,
            actual: data.len(),
        });
    }
    if &data[0..4] != MOBJ_MAGIC {
        return Err(HdmvError::InvalidMagic {
            file_kind: "MovieObject.bdmv",
        });
    }
    let version = BdmvVersion::from_bytes(&data[4..8]).ok_or(HdmvError::UnsupportedVersion {
        file_kind: "MovieObject.bdmv",
    })?;

    let section_len = read_u32_be(data, BDMV_HEADER_LEN, "MovieObject.bdmv length")? as usize;
    let body_start = BDMV_HEADER_LEN + 4;
    let body_end = body_start
        .checked_add(section_len)
        .ok_or(HdmvError::InvalidSectionBounds {
            context: "MovieObject.bdmv section end",
        })?;
    if body_end > data.len() || section_len < 6 {
        return Err(HdmvError::InvalidSectionBounds {
            context: "MovieObject.bdmv section body",
        });
    }

    let body = &data[body_start..body_end];
    let num_objects = usize::from(read_u16_be(body, 4, "MovieObject.bdmv num_objects")?);
    let mut cursor = 6usize;
    let mut objects = Vec::with_capacity(num_objects);

    for _ in 0..num_objects {
        let flags = read_u16_be(body, cursor, "MovieObject flags")?;
        let num_cmds = usize::from(read_u16_be(body, cursor + 2, "MovieObject num_cmds")?);
        cursor += 4;

        let cmds_bytes =
            num_cmds
                .checked_mul(HDMV_CMD_LEN)
                .ok_or(HdmvError::InvalidSectionBounds {
                    context: "MovieObject command array",
                })?;
        let next_cursor =
            cursor
                .checked_add(cmds_bytes)
                .ok_or(HdmvError::InvalidSectionBounds {
                    context: "MovieObject command end",
                })?;
        if next_cursor > body.len() {
            return Err(HdmvError::Truncated {
                context: "MovieObject commands",
                expected: next_cursor,
                actual: body.len(),
            });
        }

        let mut commands = Vec::with_capacity(num_cmds);
        for cmd_idx in 0..num_cmds {
            let offset = cursor + cmd_idx * HDMV_CMD_LEN;
            let mut raw = [0u8; HDMV_CMD_LEN];
            raw.copy_from_slice(&body[offset..offset + HDMV_CMD_LEN]);
            commands.push(HdmvCommand::from_bytes(raw));
        }
        cursor = next_cursor;

        objects.push(MovieObject {
            resume_intention: (flags & 0x8000) != 0,
            menu_call_mask: (flags & 0x4000) != 0,
            title_search_mask: (flags & 0x2000) != 0,
            commands,
        });
    }

    Ok(MovieObjectBdmv { version, objects })
}

/// Encodes a `MovieObjectBdmv` structure into a compliant binary `MovieObject.bdmv` buffer.
pub fn encode_movie_object_bdmv(mobj: &MovieObjectBdmv) -> Result<Vec<u8>, HdmvError> {
    let num_objects = u16::try_from(mobj.objects.len()).map_err(|_| HdmvError::CountOverflow {
        context: "MovieObject.bdmv objects",
        count: mobj.objects.len(),
    })?;

    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&num_objects.to_be_bytes());

    for obj in &mobj.objects {
        let num_cmds = u16::try_from(obj.commands.len()).map_err(|_| HdmvError::CountOverflow {
            context: "MovieObject commands",
            count: obj.commands.len(),
        })?;
        let flags = (u16::from(obj.resume_intention) << 15)
            | (u16::from(obj.menu_call_mask) << 14)
            | (u16::from(obj.title_search_mask) << 13);
        body.extend_from_slice(&flags.to_be_bytes());
        body.extend_from_slice(&num_cmds.to_be_bytes());
        for cmd in &obj.commands {
            body.extend_from_slice(&cmd.to_bytes());
        }
    }

    let body_len_u32 = u32::try_from(body.len()).map_err(|_| HdmvError::InvalidSectionBounds {
        context: "MovieObject.bdmv body length",
    })?;

    let mut out = Vec::with_capacity(BDMV_HEADER_LEN + 4 + body.len());
    out.extend_from_slice(MOBJ_MAGIC);
    out.extend_from_slice(mobj.version.as_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.resize(BDMV_HEADER_LEN, 0);
    out.extend_from_slice(&body_len_u32.to_be_bytes());
    out.extend_from_slice(&body);

    Ok(out)
}

/// Execution bounds for the pure-Rust HDMV navigation VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdmvVmConfig {
    pub max_steps: usize,
    pub max_branches: usize,
    /// Blu-ray region bitmask exposed in `PSR[20]` (`1` = Region A, `2` = B, `4` = C).
    pub region_code: u32,
}

impl Default for HdmvVmConfig {
    fn default() -> Self {
        Self {
            max_steps: 4096,
            max_branches: 64,
            region_code: 1,
        }
    }
}

/// A single `PlayPL` / `PlayPL_PI` / `PlayPL_MK` event recorded during HDMV execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdmvPlayEvent {
    pub playlist: String,
    pub play_item: Option<u32>,
    pub mark: Option<u32>,
    pub object_id: u16,
    pub pc: usize,
    pub rnd_tainted: bool,
}

/// Summary produced by `execute_hdmv`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HdmvExecutionResult {
    /// Deterministically reachable non-tainted playlists (safe to trust as verified).
    pub deterministic_playlists: BTreeSet<String>,
    /// Playlists reachable via `RND`-tainted registers or branches (NEVER trusted as verified).
    pub tainted_playlists: BTreeSet<String>,
    /// Ordered trace of playback commands reached during execution.
    pub play_events: Vec<HdmvPlayEvent>,
    /// BD-J object IDs encountered (e.g. `FirstPlayback` or `JumpTitle` into a BD-J title).
    pub encountered_bdj_objects: BTreeSet<String>,
    pub steps_executed: usize,
    pub branches_explored: usize,
    pub rnd_encountered: bool,
    pub step_limit_hit: bool,
    pub branch_limit_hit: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct CallFrame {
    object_id: u16,
    next_pc: usize,
    title_id: u32,
}

#[derive(Debug, Clone)]
struct VmBranchState {
    object_id: u16,
    pc: usize,
    gpr: Vec<u32>,
    gpr_tainted: [u64; GPR_TAINT_WORDS],
    psr: [u32; PSR_COUNT],
    call_stack: Vec<CallFrame>,
    path_tainted: bool,
}

impl VmBranchState {
    fn new(object_id: u16, initial_title: u32, region_code: u32) -> Self {
        let mut psr = [0u32; PSR_COUNT];
        psr[0] = 1;
        psr[1] = 1;
        psr[2] = 0x0FFF_0FFF;
        psr[3] = 1;
        psr[4] = initial_title;
        psr[5] = 0xFFFF;
        psr[13] = 0xFF;
        psr[16] = 0x0065_6E67; // "eng"
        psr[17] = 0x0065_6E67; // "eng"
        psr[18] = 0x0065_6E67; // "eng"
        psr[19] = 0x0000_5553; // "US"
        psr[20] = region_code;
        psr[29] = 0x0000_0003;
        psr[31] = 0x0002_0200;

        Self {
            object_id,
            pc: 0,
            gpr: vec![0u32; GPR_COUNT],
            gpr_tainted: [0u64; GPR_TAINT_WORDS],
            psr,
            call_stack: Vec::new(),
            path_tainted: false,
        }
    }

    fn is_gpr_tainted(&self, idx: usize) -> bool {
        let word = idx >> 6;
        let bit = idx & 63;
        word < GPR_TAINT_WORDS && ((self.gpr_tainted[word] >> bit) & 1) != 0
    }

    fn set_gpr_tainted(&mut self, idx: usize, tainted: bool) {
        let word = idx >> 6;
        let bit = idx & 63;
        if word < GPR_TAINT_WORDS {
            if tainted {
                self.gpr_tainted[word] |= 1u64 << bit;
            } else {
                self.gpr_tainted[word] &= !(1u64 << bit);
            }
        }
    }

    fn read_operand(&self, raw: u32, is_imm: bool) -> (u32, bool) {
        if is_imm {
            return (raw, false);
        }
        match HdmvReg::decode(raw) {
            HdmvReg::Gpr(idx) => {
                let i = usize::from(idx);
                (self.gpr[i], self.is_gpr_tainted(i))
            }
            HdmvReg::Psr(idx) => (self.psr[usize::from(idx)], false),
        }
    }

    fn dst_gpr_index(cmd: HdmvCommand) -> Option<usize> {
        if cmd.imm_op1() {
            return None;
        }
        match HdmvReg::decode(cmd.dst) {
            HdmvReg::Gpr(idx) => Some(usize::from(idx)),
            HdmvReg::Psr(_) => None,
        }
    }
}

enum StepFlow {
    Continue,
    HaltBranch,
    Fork(Box<VmBranchState>),
}

struct VmRunner<'a> {
    index: &'a IndexBdmv,
    mobj: &'a MovieObjectBdmv,
    config: HdmvVmConfig,
    result: HdmvExecutionResult,
    queue: VecDeque<VmBranchState>,
}

impl<'a> VmRunner<'a> {
    fn new(index: &'a IndexBdmv, mobj: &'a MovieObjectBdmv, config: HdmvVmConfig) -> Self {
        Self {
            index,
            mobj,
            config,
            result: HdmvExecutionResult::default(),
            queue: VecDeque::new(),
        }
    }

    fn run_queue(&mut self) -> Option<VmBranchState> {
        let mut last_clean_state: Option<VmBranchState> = None;

        while let Some(mut state) = self.queue.pop_front() {
            loop {
                if self.result.steps_executed >= self.config.max_steps {
                    self.result.step_limit_hit = true;
                    return last_clean_state;
                }

                let Some(object) = self.mobj.objects.get(usize::from(state.object_id)) else {
                    self.result.warnings.push(format!(
                        "MovieObject {} out of range (count={})",
                        state.object_id,
                        self.mobj.objects.len()
                    ));
                    break;
                };

                let Some(&cmd) = object.commands.get(state.pc) else {
                    break;
                };

                self.result.steps_executed += 1;
                match self.step_command(&mut state, cmd, object.commands.len()) {
                    StepFlow::Continue => {}
                    StepFlow::HaltBranch => break,
                    StepFlow::Fork(other) => {
                        self.queue.push_back(*other);
                    }
                }
            }

            if !state.path_tainted {
                last_clean_state = Some(state);
            }
        }

        last_clean_state
    }

    fn step_command(
        &mut self,
        state: &mut VmBranchState,
        cmd: HdmvCommand,
        cmd_count: usize,
    ) -> StepFlow {
        match cmd.grp() {
            GRP_BRANCH => self.exec_branch(state, cmd, cmd_count),
            GRP_COMPARE => self.exec_compare(state, cmd),
            GRP_SET => self.exec_set(state, cmd),
            other => {
                self.result.warnings.push(format!(
                    "unknown HDMV command group {other} at object={} pc={}",
                    state.object_id, state.pc
                ));
                state.pc += 1;
                StepFlow::Continue
            }
        }
    }

    fn exec_branch(
        &mut self,
        state: &mut VmBranchState,
        cmd: HdmvCommand,
        cmd_count: usize,
    ) -> StepFlow {
        match cmd.sub_grp() {
            BRANCH_SUB_GOTO => match cmd.branch_opt() {
                GOTO_GOTO => {
                    let (target, tainted) = state.read_operand(cmd.dst, cmd.imm_op1());
                    if tainted {
                        state.path_tainted = true;
                    }
                    let target_pc = target as usize;
                    if target_pc >= cmd_count {
                        self.result.warnings.push(format!(
                            "Goto target {target_pc} out of bounds in object {}",
                            state.object_id
                        ));
                        return StepFlow::HaltBranch;
                    }
                    state.pc = target_pc;
                    StepFlow::Continue
                }
                GOTO_BREAK => StepFlow::HaltBranch,
                GOTO_NOP => {
                    state.pc += 1;
                    StepFlow::Continue
                }
                other => {
                    self.result.warnings.push(format!(
                        "unsupported GOTO branch option {other} at object={} pc={}",
                        state.object_id, state.pc
                    ));
                    state.pc += 1;
                    StepFlow::Continue
                }
            },
            BRANCH_SUB_JUMP => self.exec_jump(state, cmd),
            BRANCH_SUB_PLAY => self.exec_play(state, cmd),
            _ => {
                state.pc += 1;
                StepFlow::Continue
            }
        }
    }

    fn exec_jump(&mut self, state: &mut VmBranchState, cmd: HdmvCommand) -> StepFlow {
        let opt = cmd.branch_opt();
        if opt == JUMP_RESUME {
            return if let Some(frame) = state.call_stack.pop() {
                state.object_id = frame.object_id;
                state.pc = frame.next_pc;
                state.psr[4] = frame.title_id;
                StepFlow::Continue
            } else {
                StepFlow::HaltBranch
            };
        }

        let (target, tainted) = state.read_operand(cmd.dst, cmd.imm_op1());
        if tainted {
            state.path_tainted = true;
        }
        let is_call = matches!(opt, CALL_OBJECT | CALL_TITLE);
        if is_call {
            if state.call_stack.len() >= MAX_CALL_DEPTH {
                self.result.warnings.push(format!(
                    "HDMV call stack depth cap ({MAX_CALL_DEPTH}) reached in object {}",
                    state.object_id
                ));
                return StepFlow::HaltBranch;
            }
            state.call_stack.push(CallFrame {
                object_id: state.object_id,
                next_pc: state.pc + 1,
                title_id: state.psr[4],
            });
        } else {
            state.call_stack.clear();
        }

        match opt {
            JUMP_OBJECT | CALL_OBJECT => {
                let Ok(obj_id) = u16::try_from(target) else {
                    self.result
                        .warnings
                        .push(format!("JumpObject target {target} exceeds u16::MAX"));
                    return StepFlow::HaltBranch;
                };
                state.object_id = obj_id;
                state.pc = 0;
                StepFlow::Continue
            }
            JUMP_TITLE | CALL_TITLE => self.transfer_to_title(state, target),
            _ => {
                state.pc += 1;
                StepFlow::Continue
            }
        }
    }

    fn transfer_to_title(&mut self, state: &mut VmBranchState, title_id: u32) -> StepFlow {
        let target_ref = match title_id {
            0 => Some(&self.index.top_menu),
            0xFFFF => Some(&self.index.first_playback),
            n => usize::try_from(n)
                .ok()
                .and_then(|idx| idx.checked_sub(1))
                .and_then(|idx| self.index.titles.get(idx))
                .map(|entry| &entry.target),
        };

        let Some(target) = target_ref else {
            self.result.warnings.push(format!(
                "JumpTitle target {title_id} out of range (titles={})",
                self.index.titles.len()
            ));
            return StepFlow::HaltBranch;
        };

        match target {
            IndexObjectRef::Hdmv { object_id, .. } => {
                state.psr[4] = title_id;
                state.object_id = *object_id;
                state.pc = 0;
                StepFlow::Continue
            }
            IndexObjectRef::Bdj { name, .. } => {
                self.result.encountered_bdj_objects.insert(name.clone());
                StepFlow::HaltBranch
            }
        }
    }

    fn exec_play(&mut self, state: &mut VmBranchState, cmd: HdmvCommand) -> StepFlow {
        match cmd.branch_opt() {
            PLAY_PL | PLAY_PL_PI | PLAY_PL_MK => {
                let (pl_val, pl_tainted) = state.read_operand(cmd.dst, cmd.imm_op1());
                let (extra_val, extra_tainted) = if cmd.branch_opt() == PLAY_PL {
                    (0, false)
                } else {
                    state.read_operand(cmd.src, cmd.imm_op2())
                };

                let is_tainted = state.path_tainted || pl_tainted || extra_tainted;
                if pl_val <= MAX_PLAYLIST_ID {
                    let playlist = format!("{pl_val:05}.mpls");
                    let play_item = (cmd.branch_opt() == PLAY_PL_PI).then_some(extra_val);
                    let mark = (cmd.branch_opt() == PLAY_PL_MK).then_some(extra_val);

                    self.result.play_events.push(HdmvPlayEvent {
                        playlist: playlist.clone(),
                        play_item,
                        mark,
                        object_id: state.object_id,
                        pc: state.pc,
                        rnd_tainted: is_tainted,
                    });

                    if is_tainted {
                        self.result.deterministic_playlists.remove(&playlist);
                        self.result.tainted_playlists.insert(playlist);
                    } else if !self.result.tainted_playlists.contains(&playlist) {
                        self.result.deterministic_playlists.insert(playlist);
                    }

                    state.psr[6] = pl_val;
                    if let Some(pi) = play_item {
                        state.psr[7] = pi;
                    }
                } else {
                    self.result.warnings.push(format!(
                        "PlayPL operand {pl_val} exceeds 99999 in object {} pc={}",
                        state.object_id, state.pc
                    ));
                }
                state.pc += 1;
                StepFlow::Continue
            }
            PLAY_TERMINATE_PL => {
                state.psr[6] = 0;
                state.pc += 1;
                StepFlow::Continue
            }
            _ => {
                state.pc += 1;
                StepFlow::Continue
            }
        }
    }

    fn exec_compare(&mut self, state: &mut VmBranchState, cmd: HdmvCommand) -> StepFlow {
        let Some(op) = CompareOp::from_raw(cmd.cmp_opt()) else {
            self.result.warnings.push(format!(
                "unsupported Compare opcode {} at object={} pc={}",
                cmd.cmp_opt(),
                state.object_id,
                state.pc
            ));
            state.pc += 1;
            return StepFlow::Continue;
        };

        let (lhs, lhs_tainted) = state.read_operand(cmd.dst, cmd.imm_op1());
        let (rhs, rhs_tainted) = state.read_operand(cmd.src, cmd.imm_op2());

        if lhs_tainted || rhs_tainted {
            state.path_tainted = true;
            if self.result.branches_explored < self.config.max_branches {
                self.result.branches_explored += 1;
                let mut false_branch = state.clone();
                false_branch.pc += 2;
                state.pc += 1;
                return StepFlow::Fork(Box::new(false_branch));
            }
            self.result.branch_limit_hit = true;
            state.pc += 1;
            return StepFlow::Continue;
        }

        if op.eval(lhs, rhs) {
            state.pc += 1;
        } else {
            state.pc += 2;
        }
        StepFlow::Continue
    }

    fn exec_set(&mut self, state: &mut VmBranchState, cmd: HdmvCommand) -> StepFlow {
        match cmd.sub_grp() {
            SET_SUB_ALU => self.exec_set_alu(state, cmd),
            SET_SUB_SYSTEM => {
                if cmd.set_opt() == SETSYS_SET_STREAM {
                    let (dst_val, _) = state.read_operand(cmd.dst, cmd.imm_op1());
                    let (src_val, _) = state.read_operand(cmd.src, cmd.imm_op2());
                    apply_set_stream(&mut state.psr, dst_val, src_val);
                }
                state.pc += 1;
                StepFlow::Continue
            }
            _ => {
                state.pc += 1;
                StepFlow::Continue
            }
        }
    }

    fn exec_set_alu(&mut self, state: &mut VmBranchState, cmd: HdmvCommand) -> StepFlow {
        let Some(dst_idx) = VmBranchState::dst_gpr_index(cmd) else {
            state.pc += 1;
            return StepFlow::Continue;
        };

        let (src_val, src_tainted) = state.read_operand(cmd.src, cmd.imm_op2());
        let dst_val = state.gpr[dst_idx];
        let dst_tainted = state.is_gpr_tainted(dst_idx);

        match cmd.set_opt() {
            SET_MOVE => {
                state.gpr[dst_idx] = src_val;
                state.set_gpr_tainted(dst_idx, src_tainted || state.path_tainted);
            }
            SET_SWAP => {
                if !cmd.imm_op2() {
                    if let HdmvReg::Gpr(src_gpr) = HdmvReg::decode(cmd.src) {
                        let s_idx = usize::from(src_gpr);
                        state.gpr.swap(dst_idx, s_idx);
                        state.set_gpr_tainted(dst_idx, src_tainted || state.path_tainted);
                        state.set_gpr_tainted(s_idx, dst_tainted || state.path_tainted);
                    }
                }
            }
            SET_RND => {
                state.gpr[dst_idx] = u32::from(src_val != 0);
                state.set_gpr_tainted(dst_idx, true);
                self.result.rnd_encountered = true;
            }
            other => {
                if let Some(new_val) = eval_binary_alu(other, dst_val, src_val) {
                    state.gpr[dst_idx] = new_val;
                    state
                        .set_gpr_tainted(dst_idx, dst_tainted || src_tainted || state.path_tainted);
                }
            }
        }

        state.pc += 1;
        StepFlow::Continue
    }
}

fn eval_binary_alu(op: u8, dst: u32, src: u32) -> Option<u32> {
    match op {
        SET_ADD => Some(dst.saturating_add(src)),
        SET_SUB => Some(dst.saturating_sub(src)),
        SET_MUL => Some(dst.saturating_mul(src)),
        SET_DIV => Some(dst.checked_div(src).unwrap_or(0)),
        SET_MOD => Some(dst.checked_rem(src).unwrap_or(0)),
        SET_AND => Some(dst & src),
        SET_OR => Some(dst | src),
        SET_XOR => Some(dst ^ src),
        SET_BITSET => Some(dst | 1u32.checked_shl(src).unwrap_or(0)),
        SET_BITCLR => Some(dst & !1u32.checked_shl(src).unwrap_or(0)),
        SET_SHL => Some(dst.checked_shl(src).unwrap_or(0)),
        SET_SHR => Some(dst.checked_shr(src).unwrap_or(0)),
        _ => None,
    }
}

fn apply_set_stream(psr: &mut [u32; PSR_COUNT], dst: u32, src: u32) {
    if (dst & 0x8000_0000) != 0 {
        psr[1] = (dst >> 16) & 0x0FFF;
    }
    if (dst & 0x0000_8000) != 0 {
        psr[2] = (psr[2] & !0x0FFF) | (dst & 0x0FFF);
    }
    if (src & 0x8000_0000) != 0 {
        psr[0] = (src >> 16) & 0x0FFF;
    }
    if (src & 0x0000_8000) != 0 {
        psr[3] = src & 0x0FFF;
    }
}

/// Executes the bounded pure-Rust HDMV VM starting from `index.first_playback`.
///
/// Tracks per-register and control-flow `RND` taint so deterministically
/// reachable playlists are strictly separated into `deterministic_playlists`,
/// while any `RND`-dependent playback targets are isolated in
/// `tainted_playlists` and never trusted as verified.
#[must_use]
pub fn execute_hdmv(
    index: &IndexBdmv,
    mobj: &MovieObjectBdmv,
    config: HdmvVmConfig,
) -> HdmvExecutionResult {
    let mut runner = VmRunner::new(index, mobj, config);

    match &index.first_playback {
        IndexObjectRef::Bdj { name, .. } => {
            runner.result.encountered_bdj_objects.insert(name.clone());
            return runner.result;
        }
        IndexObjectRef::Hdmv { object_id, .. } => {
            runner
                .queue
                .push_back(VmBranchState::new(*object_id, 0xFFFF, config.region_code));
        }
    }

    let post_first_play = runner.run_queue();

    // If FirstPlayback exited cleanly without invoking PlayPL or encountering RND,
    // and the disc declares exactly one HDMV title, probe that single title using
    // the register state established by FirstPlayback.
    if runner.result.play_events.is_empty()
        && !runner.result.rnd_encountered
        && !runner.result.step_limit_hit
        && runner.result.encountered_bdj_objects.is_empty()
    {
        let hdmv_titles: Vec<(usize, u16)> = index
            .titles
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| match entry.target {
                IndexObjectRef::Hdmv { object_id, .. } => Some((idx + 1, object_id)),
                IndexObjectRef::Bdj { .. } => None,
            })
            .collect();

        if index.titles.len() == 1 && hdmv_titles.len() == 1 {
            let (title_num, object_id) = hdmv_titles[0];
            let mut next_state = post_first_play.unwrap_or_else(|| {
                VmBranchState::new(object_id, title_num as u32, config.region_code)
            });
            next_state.object_id = object_id;
            next_state.pc = 0;
            next_state.psr[4] = title_num as u32;
            next_state.call_stack.clear();
            runner.queue.push_back(next_state);
            let _ = runner.run_queue();
        }
    }

    runner.result
}
