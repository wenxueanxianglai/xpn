//! 统一安装防回滚授权。
//!
//! REV-002/REV-010：所有 install/check/apply install 必须使用同一个授权对象；
//! `state.applied_media` 是唯一权威，不引入独立 sequence cache。
//! `enforce` 必须在 state lock 内调用；`record` 只在执行成功后、提交前调用。

use crate::state::State;
use crate::trustgate::VerifiedMedia;
use crate::xpkg::Result;

pub struct InstallAuthorization;

impl InstallAuthorization {
    pub fn from_verified(_media: &VerifiedMedia) -> Result<Self> {
        Ok(Self)
    }

    /// V-DEC-04：移除 sequence/floor/applied_media 高水位防回滚；允许任意版本/降级。
    pub fn enforce(&self, _state: &State) -> Result<()> {
        Ok(())
    }

    /// V-DEC-04：不再记录/强制高水位防回滚状态。
    pub fn record(&self, _state: &mut State) {}
}
