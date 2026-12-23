//! POSIX ACL text and edits shared by getfacl and setfacl.
use crate::accounts::Accounts;
use alloc::collections::BTreeMap;
use ext4_control::attributes::AclSnapshot;
use ext4_core::{AclGroup, AclKind, AclPermissions, AclUser, Ext4Gid, Ext4Uid, PosixAcl};
use ext4_security::{Principal, PrincipalQuery};

/// Decodes one slot. Inode mode bits are the access policy when no ACL is stored.
/// # Errors
/// Rejects a malformed ACL and failure allocating its named entries.
pub fn policy(snapshot: &AclSnapshot<'_>, kind: AclKind) -> Result<Option<PosixAcl>, String> {
    let value = match kind {
        AclKind::Access => snapshot.access,
        AclKind::Default => snapshot.default_acl,
    };
    if value.is_empty() || value == ABSENT {
        return Ok(
            (kind == AclKind::Access).then(|| PosixAcl::from_mode(snapshot.security.permissions()))
        );
    }
    PosixAcl::parse(value)
        .map(Some)
        .map_err(|e| format!("invalid ACL: {e:?}"))
}

/// A version header without entries removes the stored slot.
const ABSENT: [u8; 4] = 1_u32.to_le_bytes();

/// Encodes a policy for its slot, or the header that removes it.
/// # Errors
/// Rejects a policy above the ext4 attribute size limit.
pub fn slot_value(acl: Option<&PosixAcl>) -> Result<Vec<u8>, String> {
    acl.map_or_else(
        || Ok(ABSENT.to_vec()),
        |acl| {
            acl.value()
                .map(|value| value.bytes().to_vec())
                .map_err(|e| format!("cannot store ACL: {e:?}"))
        },
    )
}

/// Whether an entry shows its permissions after masking.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Effective {
    /// Only where the mask removes a permission.
    #[default]
    Reduced,
    /// On every entry subject to the mask.
    Always,
    /// Never.
    Hidden,
}

/// Lists every entry in canonical order, before masking.
fn entries(acl: &PosixAcl) -> impl Iterator<Item = (&'static str, Option<u32>, u16, bool)> + '_ {
    let users = acl.users().iter().map(|user| {
        (
            "user",
            Some(user.uid().as_u32()),
            user.permissions().bits(),
            true,
        )
    });
    let groups = acl.groups().iter().map(|group| {
        (
            "group",
            Some(group.gid().as_u32()),
            group.permissions().bits(),
            true,
        )
    });
    core::iter::once(("user", None, acl.owner().bits(), false))
        .chain(users)
        .chain([("group", None, acl.group().bits(), true)])
        .chain(groups)
        .chain(acl.mask().map(|mask| ("mask", None, mask.bits(), false)))
        .chain([("other", None, acl.other().bits(), false)])
}

/// Displays each grant before masking, with a comment for its effective permissions.
pub fn render(acl: &PosixAcl, prefix: &str, effective: Effective) -> String {
    let mask = acl.mask().map_or(7, AclPermissions::bits);
    let mut output = String::new();
    for (tag, id, bits, masked) in entries(acl) {
        let name = id.map_or_else(String::new, |id| id.to_string());
        output.push_str(&format!("{prefix}{tag}:{name}:{}", rwx(bits)));
        let reduced = bits & mask;
        let shown = match effective {
            Effective::Reduced => reduced != bits,
            Effective::Always => true,
            Effective::Hidden => false,
        };
        if masked && shown {
            output.push_str(&format!("\t#effective:{}", rwx(reduced)));
        }
        output.push('\n');
    }
    output
}

/// Class bits do not carry setid or sticky semantics.
fn rwx(bits: u16) -> String {
    [(4, 'r'), (2, 'w'), (1, 'x')]
        .into_iter()
        .map(|(bit, c)| if bits & bit != 0 { c } else { '-' })
        .collect()
}

/// Permissions as written, before `X` is evaluated on each file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions {
    /// Unconditional rwx bits.
    bits: u16,
    /// Grant execution on directories and files that already have an execute bit.
    conditional_execute: bool,
}

impl Permissions {
    /// # Errors
    /// Accepts one octal digit or any combination of `rwxX-`.
    fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("invalid ACL permissions '{text}'");
        let mut value = Self {
            bits: 0,
            conditional_execute: false,
        };
        if text.is_empty() {
            return Err(invalid());
        }
        if let Some(digit) = text.chars().next().and_then(|c| c.to_digit(8))
            && text.len() == 1
        {
            value.bits = u16::try_from(digit).map_err(|_| invalid())?;
            return Ok(value);
        }
        for c in text.chars() {
            match c {
                'r' => value.bits |= 4,
                'w' => value.bits |= 2,
                'x' => value.bits |= 1,
                'X' => value.conditional_execute = true,
                '-' => {}
                _ => return Err(invalid()),
            }
        }
        Ok(value)
    }
}

/// Class or principal selected by one entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Subject {
    /// File owner.
    Owner,
    /// Named user.
    User(Principal<Ext4Uid>),
    /// Owning group.
    OwningGroup,
    /// Named group.
    Group(Principal<Ext4Gid>),
    /// Upper bound of the group class.
    Mask,
    /// Subjects matching no other entry.
    Other,
}

/// One parsed entry. Entries to remove carry no permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Slot addressed by the entry.
    kind: AclKind,
    /// Class or principal.
    subject: Subject,
    /// Requested permissions, absent only when removing.
    permissions: Option<Permissions>,
}

/// Where an entry list comes from determines its separators and whether it names permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Syntax {
    /// Entries to add or change.
    Assign,
    /// Entries to remove, written without permissions.
    Remove,
}

/// Parses comma- or line-separated entries. `#` starts a comment.
/// # Errors
/// Rejects malformed entries and unknown accounts before any file is visited.
pub fn parse_entries(
    text: &str,
    syntax: Syntax,
    promote: bool,
    accounts: &Accounts,
) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.split_once('#').map_or(line, |(entry, _)| entry);
        for item in line.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            entries.push(parse_entry(item, syntax, promote, accounts)?);
        }
    }
    if entries.is_empty() {
        return Err("empty ACL specification".into());
    }
    Ok(entries)
}

/// # Errors
/// Rejects ambiguous forms instead of choosing a different subject.
fn parse_entry(
    item: &str,
    syntax: Syntax,
    promote: bool,
    accounts: &Accounts,
) -> Result<Entry, String> {
    let invalid = || format!("invalid ACL entry '{item}'");
    let fields: Vec<&str> = item.split(':').map(str::trim).collect();
    let mut kind = if promote {
        AclKind::Default
    } else {
        AclKind::Access
    };
    let fields = match fields.as_slice() {
        ["d" | "default", ..] if promote => return Err(invalid()),
        ["d" | "default", rest @ ..] if !rest.is_empty() => {
            kind = AclKind::Default;
            rest
        }
        all => all,
    };
    let (tag, rest) = match fields {
        ["u" | "user", rest @ ..] => ('u', rest),
        ["g" | "group", rest @ ..] => ('g', rest),
        ["m" | "mask", rest @ ..] => ('m', rest),
        ["o" | "other", rest @ ..] => ('o', rest),
        // The user tag may be omitted before a nonempty name.
        [name, ..] if !name.is_empty() => ('u', fields),
        _ => return Err(invalid()),
    };
    let (id, permissions) = match (tag, syntax, rest) {
        // mask and other may omit the empty qualifier.
        ('m' | 'o', Syntax::Assign, [permissions] | ["", permissions]) => ("", Some(*permissions)),
        ('u' | 'g', Syntax::Assign, [id, permissions]) => (*id, Some(*permissions)),
        ('m' | 'o', Syntax::Remove, [] | [""] | ["", ""]) => ("", None),
        ('u' | 'g', Syntax::Remove, [] | [""] | ["", ""]) => ("", None),
        ('u' | 'g', Syntax::Remove, [id] | [id, ""]) => (*id, None),
        _ => return Err(invalid()),
    };
    let subject = match (tag, id) {
        ('u', "") => Subject::Owner,
        ('u', id) => Subject::User(accounts.user(id)?),
        ('g', "") => Subject::OwningGroup,
        ('g', id) => Subject::Group(accounts.group(id)?),
        ('m', _) => Subject::Mask,
        _ => Subject::Other,
    };
    Ok(Entry {
        kind,
        subject,
        permissions: permissions.map(Permissions::parse).transpose()?,
    })
}

/// One operation in command-line order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// Add or replace individual entries.
    Modify(Vec<Entry>),
    /// Remove entries. Missing entries are ignored.
    Remove(Vec<Entry>),
    /// Replace each slot named by an entry with exactly the given entries.
    Replace(Vec<Entry>),
    /// Remove named entries, the mask and the default ACL.
    RemoveExtended,
    /// Remove the default ACL.
    RemoveDefault,
}

/// How the group-class mask follows an edit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MaskPolicy {
    /// Cover the group class unless an entry sets the mask explicitly.
    #[default]
    Automatic,
    /// Cover the group class even after an explicit mask entry.
    Always,
    /// Keep the current mask, adding one only where the ACL requires it.
    Keep,
}

/// A complete request, independent of the files it is applied to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Edit {
    /// Operations applied in order.
    pub steps: Vec<Step>,
    /// Mask calculation after all operations.
    pub mask: MaskPolicy,
}

/// Result for one inode. An absent default policy means no inheritance ACL.
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    /// Complete access policy.
    pub access: PosixAcl,
    /// Complete inheritance policy.
    pub default_acl: Option<PosixAcl>,
}

/// Editable entries of one slot. It may be incomplete until every step has run.
#[derive(Clone, Default)]
struct Draft {
    /// Owner class.
    owner: Option<u16>,
    /// Named users by UID.
    users: BTreeMap<u32, u16>,
    /// Owning group before masking.
    group: Option<u16>,
    /// Named groups by GID.
    groups: BTreeMap<u32, u16>,
    /// Group-class bound.
    mask: Option<u16>,
    /// Remaining subjects.
    other: Option<u16>,
    /// Whether any step addressed this slot.
    touched: bool,
    /// Whether the last mask change was an explicit entry.
    explicit_mask: bool,
}

impl Draft {
    /// Starts from stored entries.
    fn from_policy(acl: &PosixAcl) -> Self {
        Self {
            owner: Some(acl.owner().bits()),
            users: acl
                .users()
                .iter()
                .map(|user| (user.uid().as_u32(), user.permissions().bits()))
                .collect(),
            group: Some(acl.group().bits()),
            groups: acl
                .groups()
                .iter()
                .map(|group| (group.gid().as_u32(), group.permissions().bits()))
                .collect(),
            mask: acl.mask().map(AclPermissions::bits),
            other: Some(acl.other().bits()),
            touched: false,
            explicit_mask: false,
        }
    }

    /// Reports a slot without a single entry, which means no ACL.
    fn is_empty(&self) -> bool {
        self.owner.is_none()
            && self.group.is_none()
            && self.other.is_none()
            && self.mask.is_none()
            && self.users.is_empty()
            && self.groups.is_empty()
    }

    /// Reports an execute grant to any subject.
    fn executable(&self) -> bool {
        [self.owner, self.group, self.other]
            .into_iter()
            .flatten()
            .chain(self.users.values().copied())
            .chain(self.groups.values().copied())
            .any(|bits| bits & 1 != 0)
    }

    /// Leaves only the base classes, without widening the owning group beyond its mask.
    fn remove_extended(&mut self) {
        self.users.clear();
        self.groups.clear();
        if let (Some(mask), Some(group)) = (self.mask.take(), &mut self.group) {
            *group &= mask;
        }
        self.explicit_mask = false;
        self.touched = true;
    }

    /// # Errors
    /// Reports a Windows account without a number on this filesystem.
    fn edit(
        &mut self,
        entry: &Entry,
        directory: bool,
        resolve: &impl Fn(PrincipalQuery) -> Result<u32, String>,
    ) -> Result<(), String> {
        let bits = entry.permissions.map(|requested| {
            let execute = requested.conditional_execute && (directory || self.executable());
            requested.bits | u16::from(execute)
        });
        self.touched = true;
        let named = |entries: &mut BTreeMap<u32, u16>, id| match bits {
            Some(bits) => entries.insert(id, bits),
            None => entries.remove(&id),
        };
        match entry.subject {
            Subject::Owner => self.owner = bits,
            Subject::OwningGroup => self.group = bits,
            Subject::Other => self.other = bits,
            Subject::Mask => {
                self.mask = bits;
                self.explicit_mask = bits.is_some();
            }
            Subject::User(principal) => {
                let id = match principal {
                    Principal::Numeric(uid) => uid.as_u32(),
                    Principal::Windows(sid) => resolve(PrincipalQuery::User(sid))?,
                };
                named(&mut self.users, id);
            }
            Subject::Group(principal) => {
                let id = match principal {
                    Principal::Numeric(gid) => gid.as_u32(),
                    Principal::Windows(sid) => resolve(PrincipalQuery::Group(sid))?,
                };
                named(&mut self.groups, id);
            }
        }
        Ok(())
    }

    /// Completes the mask and validates the slot.
    /// # Errors
    /// A policy must keep its owner, owning group and other entries.
    fn finish(mut self, policy: MaskPolicy) -> Result<PosixAcl, String> {
        let (Some(owner), Some(group), Some(other)) = (self.owner, self.group, self.other) else {
            return Err("ACL must have user::, group:: and other:: entries".into());
        };
        let extended = !self.users.is_empty() || !self.groups.is_empty();
        if self.touched && (extended || self.mask.is_some()) {
            let recalculate = match policy {
                MaskPolicy::Automatic => !self.explicit_mask,
                MaskPolicy::Always => true,
                MaskPolicy::Keep => false,
            };
            let covering = self
                .users
                .values()
                .chain(self.groups.values())
                .fold(group, |union, bits| union | bits);
            self.mask = Some(if recalculate {
                covering
            } else {
                self.mask.unwrap_or(group)
            });
        }
        let class = |bits| AclPermissions::parse(bits).map_err(|e| format!("{e:?}"));
        let users = self
            .users
            .into_iter()
            .map(|(id, bits)| Ok(AclUser::new(Ext4Uid::from_u32(id), class(bits)?)))
            .collect::<Result<_, String>>()?;
        let groups = self
            .groups
            .into_iter()
            .map(|(id, bits)| Ok(AclGroup::new(Ext4Gid::from_u32(id), class(bits)?)))
            .collect::<Result<_, String>>()?;
        PosixAcl::from_entries(
            class(owner)?,
            users,
            class(group)?,
            groups,
            self.mask.map(class).transpose()?,
            class(other)?,
        )
        .map_err(|e| format!("invalid ACL: {e:?}"))
    }
}

impl Edit {
    /// Calculates both slots from one observation without changing the inode.
    ///
    /// Below a recursive operand, default entries do not apply to other file types.
    /// # Errors
    /// Reports incomplete policies, unmapped accounts and default entries for a named
    /// operand that is not a directory.
    pub fn plan(
        &self,
        snapshot: &AclSnapshot<'_>,
        directory: bool,
        recursive: bool,
        resolve: impl Fn(PrincipalQuery) -> Result<u32, String>,
    ) -> Result<Plan, String> {
        let access = policy(snapshot, AclKind::Access)?.ok_or("missing access policy")?;
        let mut access = Draft::from_policy(&access);
        let mut default_acl = policy(snapshot, AclKind::Default)?
            .as_ref()
            .map(Draft::from_policy)
            .unwrap_or_default();
        for step in &self.steps {
            let (Step::Modify(entries) | Step::Remove(entries) | Step::Replace(entries)) = step
            else {
                if *step == Step::RemoveExtended {
                    access.remove_extended();
                }
                default_acl = Draft {
                    touched: true,
                    ..Draft::default()
                };
                continue;
            };
            let assigns = !matches!(step, Step::Remove(_));
            let mut selected = Vec::new();
            for entry in entries {
                if entry.kind == AclKind::Default && !directory && assigns {
                    if recursive {
                        continue;
                    }
                    return Err("only directories can have default ACLs".into());
                }
                selected.push(entry);
            }
            if matches!(step, Step::Replace(_)) {
                for (kind, slot) in [
                    (AclKind::Access, &mut access),
                    (AclKind::Default, &mut default_acl),
                ] {
                    if selected.iter().any(|entry| entry.kind == kind) {
                        *slot = Draft::default();
                    }
                }
            }
            for entry in selected {
                let slot = match entry.kind {
                    AclKind::Access => &mut access,
                    AclKind::Default => &mut default_acl,
                };
                slot.edit(entry, directory, &resolve)?;
            }
        }
        if !default_acl.is_empty() && default_acl.touched {
            default_acl.owner = default_acl.owner.or(access.owner);
            default_acl.group = default_acl.group.or(access.group);
            default_acl.other = default_acl.other.or(access.other);
        }
        Ok(Plan {
            access: access.finish(self.mask)?,
            default_acl: if default_acl.is_empty() {
                None
            } else {
                Some(default_acl.finish(self.mask)?)
            },
        })
    }
}

/// Compact single-line form of a proposed result.
pub fn summary(plan: &Plan) -> String {
    let list = |acl: &PosixAcl, prefix: &str| {
        entries(acl)
            .map(|(tag, id, bits, _)| {
                let name = id.map_or_else(String::new, |id| id.to_string());
                format!("{prefix}{tag}:{name}:{}", rwx(bits))
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let access = list(&plan.access, "");
    plan.default_acl.as_ref().map_or_else(
        || access.clone(),
        |acl| format!("{access},{}", list(acl, "default:")),
    )
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "ACL results are asserted separately from fallible specification parsing"
)]
mod tests {
    use super::*;
    use ext4_core::{Ext4Owner, Ext4Permissions, Ext4Security};

    /// Applies one command-line edit to a starting policy.
    /// # Errors
    /// Propagates parsing and planning diagnostics.
    fn planned(
        mode: u16,
        start: Option<&str>,
        directory: bool,
        steps: Vec<Step>,
        mask: MaskPolicy,
    ) -> Result<String, String> {
        let owner = Ext4Owner::new(Ext4Uid::from_u32(1), Ext4Gid::from_u32(2));
        let security = |mode| {
            Ext4Permissions::new(mode)
                .map(|permissions| Ext4Security::new(owner, permissions))
                .map_err(|e| format!("{e:?}"))
        };
        let empty = AclSnapshot {
            security: security(mode)?,
            access: &[],
            default_acl: &[],
        };
        let unresolved = |_| Err("unmapped".to_owned());
        let (mut access, mut default_acl) = (Vec::new(), Vec::new());
        if let Some(text) = start {
            let edit = Edit {
                steps: vec![Step::Replace(assign(text)?)],
                mask: MaskPolicy::Automatic,
            };
            let plan = edit.plan(&empty, true, false, unresolved)?;
            access = slot_value(Some(&plan.access))?;
            default_acl = slot_value(plan.default_acl.as_ref())?;
        }
        let snapshot = AclSnapshot {
            security: empty.security,
            access: &access,
            default_acl: &default_acl,
        };
        Edit { steps, mask }
            .plan(&snapshot, directory, false, unresolved)
            .map(|plan| summary(&plan))
    }

    /// # Errors
    /// Propagates specification diagnostics.
    fn assign(text: &str) -> Result<Vec<Entry>, String> {
        parse_entries(text, Syntax::Assign, false, &Accounts::default())
    }

    /// # Errors
    /// Propagates specification diagnostics.
    fn removal(text: &str) -> Result<Vec<Entry>, String> {
        parse_entries(text, Syntax::Remove, false, &Accounts::default())
    }

    /// # Errors
    /// Reports an unexpected rejection of a supported edit.
    /// # Panics
    /// The mask covers the group class unless it was requested or explicitly kept.
    #[test]
    fn mask_follows_the_group_class() -> Result<(), String> {
        use MaskPolicy::{Always, Automatic, Keep};
        for (spec, policy, expected) in [
            (
                "u:5:rw",
                Automatic,
                "user::rw-,user:5:rw-,group::r--,mask::rw-,other::r--",
            ),
            (
                "u:5:rw",
                Keep,
                "user::rw-,user:5:rw-,group::r--,mask::r--,other::r--",
            ),
            (
                "u:5:rw,m::x",
                Automatic,
                "user::rw-,user:5:rw-,group::r--,mask::--x,other::r--",
            ),
            (
                "5:rw,m:x",
                Always,
                "user::rw-,user:5:rw-,group::r--,mask::rw-,other::r--",
            ),
            ("o:0,g::7", Automatic, "user::rw-,group::rwx,other::---"),
        ] {
            let steps = vec![Step::Modify(assign(spec)?)];
            assert_eq!(
                planned(0o644, None, false, steps, policy).as_deref(),
                Ok(expected)
            );
        }
        Ok(())
    }

    /// # Errors
    /// Reports an unexpected rejection of a supported edit.
    /// # Panics
    /// Removing a named entry keeps the mask. Removing the extended ACL cannot widen the group.
    #[test]
    fn removal_and_replacement() -> Result<(), String> {
        let start = "u::rwx,u:5:rw,g::rwx,m::r,o::-,d:u:5:7";
        let access = "user::rwx,user:5:rw-,group::rwx,mask::r--,other::---";
        let inherited = "default:user::rwx,default:user:5:rwx,default:group::rwx,\
                         default:mask::rwx,default:other::---";
        let run = |steps| planned(0o740, Some(start), true, steps, MaskPolicy::Automatic);
        assert_eq!(run(Vec::new()), Ok(format!("{access},{inherited}")));
        assert_eq!(
            run(vec![Step::Remove(removal("u:5,g:9")?), Step::RemoveDefault]).as_deref(),
            Ok("user::rwx,group::rwx,mask::rwx,other::---")
        );
        assert_eq!(
            run(vec![Step::RemoveExtended]).as_deref(),
            Ok("user::rwx,group::r--,other::---")
        );
        assert_eq!(
            run(vec![Step::Replace(assign("d:u::r,d:g::r,d:o::-")?)]),
            Ok(format!(
                "{access},default:user::r--,default:group::r--,default:other::---"
            ))
        );
        assert!(run(vec![Step::Remove(removal("u:")?)]).is_err());
        assert!(run(vec![Step::Replace(assign("u::rwx")?)]).is_err());
        Ok(())
    }

    /// # Errors
    /// Reports an unexpected rejection of a supported edit.
    /// # Panics
    /// Conditional execution depends on the inode, and only directories accept defaults.
    #[test]
    fn inode_dependent_entries() -> Result<(), String> {
        let step = |spec| Ok::<_, String>(vec![Step::Modify(assign(spec)?)]);
        let run =
            |mode, directory, steps| planned(mode, None, directory, steps, MaskPolicy::Automatic);
        assert!(run(0o644, false, step("g::rX")?)?.contains("group::r--"));
        assert!(run(0o744, false, step("g::rX")?)?.contains("group::r-x"));
        assert!(run(0o644, true, step("g::rX")?)?.contains("group::r-x"));
        assert!(run(0o644, false, step("d:u:5:r")?).is_err());
        assert!(run(0o755, true, step("d:u:5:r")?)?.ends_with(
            "default:user::rwx,default:user:5:r--,default:group::r-x,default:mask::r-x,default:other::r-x"
        ));
        Ok(())
    }

    /// # Panics
    /// Malformed entries must not be reinterpreted as another subject.
    #[test]
    fn malformed_specifications() {
        for text in [
            "",
            "u:5",
            "u:5:",
            "u:5:rq",
            "u:5:8",
            "m:x:r",
            "u:5:r:w",
            ":r",
            "u:4294967295:r",
        ] {
            assert!(assign(text).is_err(), "{text}");
        }
        for text in ["u:5:r", "m:r", "u:5:r:w"] {
            assert!(removal(text).is_err(), "{text}");
        }
    }
}
