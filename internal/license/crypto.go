package license

import (
	"crypto/md5"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// DefaultPublicKeyPEM 为深澜自助授权服务文档提供的标准 RSA 解密公钥。
const DefaultPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MIIBITANBgkqhkiG9w0BAQEFAAOCAQ4AMIIBCQKCAQB26ofreoQuTJC0r6Vtm88Q
yhPhXzPI8mAmpBL79N4Dc+obXkTkQ960yFBymU11oGpMWHFD2o9Hjr/1hV29E9F3
+VCX/u6oEI3aJItmn3jaKQghkb14ECKxTCyyqeRE3YP0H1OaLGaq4o5PH/e0Hlk2
LSYie9AjBb/elXF6Y/IzG6DFDFbwnud+k1QDbYvzs52SejYy38pGOy6vecfvA17V
NHcKAPHZtZlhlgD2iVbotYluYqAkNKitjyrUEr0WrQhm9dGfgtzV0H1D6p3y+tgY
+NG74IxMmGhBGeqZiOalJ3ONehVLndrcgIDs7slIxGLA0qTb4IRxjmS0TsHUSWpf
AgMBAAE=
-----END PUBLIC KEY-----`

// DefaultProject 为沿用的防代理授权项目标识。
const DefaultProject = "srun-dpi"

// Claims 表示解密校验后的授权载荷。
type Claims struct {
	Issuer    string         `json:"iss"`
	Audience  string         `json:"aud"`
	Subject   string         `json:"sub"`
	ExpiresAt int64          `json:"exp"`
	IssuedAt  int64          `json:"iat,omitempty"`
	Ext       map[string]any `json:"ext,omitempty"`
	Algorithm string         `json:"-"`
}

// Permanent 返回是否为永久授权（exp == 0）。
func (c Claims) Permanent() bool {
	return c.ExpiresAt == 0
}

// ExpireTime 返回到期时间；永久授权返回零值。
func (c Claims) ExpireTime() time.Time {
	if c.ExpiresAt <= 0 {
		return time.Time{}
	}
	return time.Unix(c.ExpiresAt, 0).UTC()
}

// IssueTime 返回签发时间；未提供时返回零值。
func (c Claims) IssueTime() time.Time {
	if c.IssuedAt <= 0 {
		return time.Time{}
	}
	return time.Unix(c.IssuedAt, 0).UTC()
}

// ParseRSAPublicKey 解析 PEM 格式的 RSA 公钥（兼容 PKIX 与 PKCS#1）。
func ParseRSAPublicKey(pemData string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemData)))
	if block == nil {
		return nil, errors.New("无效的 RSA 公钥 PEM 格式")
	}
	if pubAny, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("PEM 公钥不是 RSA 类型")
		}
		return pub, nil
	}
	if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	return nil, errors.New("解析 RSA 公钥失败")
}

// DecryptRSALicense 使用 RSA 公钥解密由私钥加密（PKCS#1 v1.5 type 1）并 Base64 编码的授权码。
// 支持单块及多块拼接密文。
func DecryptRSALicense(pub *rsa.PublicKey, licenseCode string) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("RSA 公钥为空")
	}
	cleaned := strings.Join(strings.Fields(strings.TrimSpace(licenseCode)), "")
	if cleaned == "" {
		return nil, errors.New("授权码不能为空")
	}
	cipherBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		// 兼容 URL-safe 或缺少填充的 Base64
		if alt, altErr := base64.RawStdEncoding.DecodeString(cleaned); altErr == nil {
			cipherBytes = alt
		} else if altURL, urlErr := base64.URLEncoding.DecodeString(cleaned); urlErr == nil {
			cipherBytes = altURL
		} else {
			return nil, fmt.Errorf("授权码 Base64 解码失败: %w", err)
		}
	}
	k := pub.Size()
	if k <= 11 || len(cipherBytes) == 0 || len(cipherBytes)%k != 0 {
		return nil, fmt.Errorf("授权码密文长度(%d)不是 RSA 模长(%d)的整数倍", len(cipherBytes), k)
	}
	e := big.NewInt(int64(pub.E))
	var plain []byte
	for offset := 0; offset < len(cipherBytes); offset += k {
		chunk := cipherBytes[offset : offset+k]
		c := new(big.Int).SetBytes(chunk)
		if c.Cmp(pub.N) >= 0 {
			return nil, errors.New("授权码密文块超出 RSA 模数范围")
		}
		m := new(big.Int).Exp(c, e, pub.N)
		em := make([]byte, k)
		mBytes := m.Bytes()
		copy(em[k-len(mBytes):], mBytes)
		unpadded, err := unpadPKCS1v15Type1(em)
		if err != nil {
			return nil, err
		}
		plain = append(plain, unpadded...)
	}
	return plain, nil
}

// unpadPKCS1v15Type1 解析私钥加密产生的 PKCS#1 v1.5 block type 1 填充：0x00 || 0x01 || 0xFF... || 0x00 || payload。
func unpadPKCS1v15Type1(em []byte) ([]byte, error) {
	if len(em) < 11 {
		return nil, errors.New("RSA 块长度不足")
	}
	if em[0] != 0x00 || em[1] != 0x01 {
		return nil, errors.New("授权码签名校验失败（PKCS#1 填充头不匹配）")
	}
	idx := 2
	for idx < len(em) && em[idx] == 0xFF {
		idx++
	}
	if idx-2 < 8 || idx >= len(em) || em[idx] != 0x00 {
		return nil, errors.New("授权码签名校验失败（PKCS#1 分隔符无效）")
	}
	return em[idx+1:], nil
}

// VerifyRSALicense 解密并校验 RSA 授权码的项目标识、机器码与有效期。
func VerifyRSALicense(pub *rsa.PublicKey, licenseCode, expectedProject, expectedMachineID string, now time.Time) (Claims, error) {
	plain, err := DecryptRSALicense(pub, licenseCode)
	if err != nil {
		return Claims{}, err
	}
	var claims Claims
	if err := json.Unmarshal(plain, &claims); err != nil {
		return Claims{}, fmt.Errorf("授权码载荷 JSON 解析失败: %w", err)
	}
	claims.Algorithm = "rsa"
	claims.Issuer = strings.TrimSpace(claims.Issuer)
	claims.Audience = strings.TrimSpace(claims.Audience)
	claims.Subject = strings.TrimSpace(claims.Subject)

	if err := validateClaims(claims, expectedProject, expectedMachineID, now); err != nil {
		return claims, err
	}
	return claims, nil
}

// VerifyGenericLicense 兼容校验自助授权服务的 32 位通用算法（MD5 前 26 位 + 后 6 位 YYMMDD 或 000000 永久）。
func VerifyGenericLicense(licenseCode, salt, expectedProject, expectedMachineID string, now time.Time) (Claims, error) {
	if strings.TrimSpace(salt) == "" {
		return Claims{}, errors.New("未配置通用算法盐值")
	}
	cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(licenseCode), "-", ""))
	if len(cleaned) != 32 {
		return Claims{}, errors.New("通用授权码长度必须为 32 位")
	}
	sigPart := cleaned[:26]
	datePart := cleaned[26:]
	machineID := strings.TrimSpace(expectedMachineID)
	project := strings.TrimSpace(expectedProject)
	signStr := fmt.Sprintf("%s:%s:%s:%s", machineID, project, datePart, salt)
	sum := md5.Sum([]byte(signStr))
	expectedSig := hex.EncodeToString(sum[:])[:26]
	if sigPart != expectedSig {
		return Claims{}, errors.New("通用授权码校验不合法")
	}

	claims := Claims{
		Issuer:    project,
		Audience:  machineID,
		Subject:   "prod",
		Algorithm: "generic",
	}
	if datePart == "000000" {
		claims.ExpiresAt = 0
		return claims, nil
	}
	expDate, err := time.ParseInLocation("20060102 15:04:05", "20"+datePart+" 23:59:59", time.Local)
	if err != nil {
		return claims, fmt.Errorf("通用授权码到期时间格式无效: %w", err)
	}
	claims.ExpiresAt = expDate.Unix()
	if now.Unix() > claims.ExpiresAt {
		return claims, ErrExpired
	}
	return claims, nil
}

var (
	// ErrExpired 表示授权已过期。
	ErrExpired = errors.New("授权已过期")
	// ErrProjectMismatch 表示授权项目标识不匹配。
	ErrProjectMismatch = errors.New("授权项目标识不匹配")
	// ErrMachineMismatch 表示授权机器码与当前主机不一致。
	ErrMachineMismatch = errors.New("授权机器码与当前设备不匹配")
)

func validateClaims(claims Claims, expectedProject, expectedMachineID string, now time.Time) error {
	expectedProject = strings.TrimSpace(expectedProject)
	expectedMachineID = strings.TrimSpace(expectedMachineID)
	if expectedProject != "" && !strings.EqualFold(claims.Issuer, expectedProject) {
		return fmt.Errorf("%w: 期望 %s，实际 %s", ErrProjectMismatch, expectedProject, claims.Issuer)
	}
	if expectedMachineID != "" && !strings.EqualFold(claims.Audience, expectedMachineID) {
		return fmt.Errorf("%w: 期望 %s，实际 %s", ErrMachineMismatch, expectedMachineID, claims.Audience)
	}
	if claims.ExpiresAt < 0 {
		return errors.New("授权到期时间非法")
	}
	if claims.ExpiresAt > 0 && now.Unix() > claims.ExpiresAt {
		return ErrExpired
	}
	return nil
}

// looksLikeGenericCode 判断是否为 32 位通用授权码（去除 '-' 后 32 个 ASCII 十六进制/数字字符）。
func looksLikeGenericCode(code string) bool {
	cleaned := strings.ReplaceAll(strings.TrimSpace(code), "-", "")
	if len(cleaned) != 32 {
		return false
	}
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
