package service

import (
	"errors"
	"net/http"
)

// LoginErrorResponse is safe to return to clients and to use for diagnostics.
// Its fields come from this fixed allowlist, never from a provider's error text.
type LoginErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PublicLoginError classifies a failed verification without exposing vendor
// messages, unknown vendor codes, credentials, URLs, or transport details.
func PublicLoginError(err error) (int, LoginErrorResponse) {
	unavailable := LoginErrorResponse{"validation_unavailable", "验证服务暂时不可用，请稍后重试。"}
	var business *netVerBusinessError
	if errors.As(err, &business) && business != nil {
		var result LoginErrorResponse
		switch business.Code {
		case "DEVICE_MISMATCH":
			result = LoginErrorResponse{"device_mismatch", "卡密已绑定其他设备，请先解绑原设备或联系管理员。"}
		case "ORIGINAL_DEVICE_UNBIND_REQUIRED":
			result = LoginErrorResponse{"original_device_unbind_required", "此卡密需先在原设备解绑，再在当前设备登录。"}
		case "CREDENTIAL_NOT_FOUND":
			result = LoginErrorResponse{"card_invalid", "卡密无效，请检查后重试。"}
		case "CREDENTIAL_EXPIRED":
			result = LoginErrorResponse{"card_expired", "卡密已到期，请续费或更换卡密。"}
		case "CREDENTIAL_DISABLED":
			result = LoginErrorResponse{"card_disabled", "卡密已被禁用，请联系管理员。"}
		case "CREDENTIAL_NOT_ACTIVATED":
			result = LoginErrorResponse{"card_not_activated", "卡密尚未激活，请先激活或联系管理员。"}
		case "SESSION_LIMIT_EXCEEDED", "CONCURRENT_LOGIN_DENIED":
			result = LoginErrorResponse{"session_limit", "此卡密的在线会话已达上限，请关闭其他客户端后重试。"}
		case "VERSION_REJECTED":
			result = LoginErrorResponse{"version_rejected", "客户端版本不符合验证要求，请更新后重试。"}
		default:
			return http.StatusServiceUnavailable, unavailable
		}
		return http.StatusUnauthorized, result
	}
	if errors.Is(err, ErrRejected) {
		return http.StatusUnauthorized, LoginErrorResponse{"card_invalid", "卡密无效或已到期，请检查后重试。"}
	}
	return http.StatusServiceUnavailable, unavailable
}
