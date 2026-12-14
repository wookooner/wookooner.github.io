---
title: "SecMakeSPNEx2"
ko: "서비스 공급자 이름 생성(확장2)"
kind: function
summary: "SecMakeSPNEx2는 특정 보안 서비스 공급자와 통신할 때 사용할 수 있는 서비스 공급자 이름 문자열을 만든다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SecMakeSPN]]", "[[SecMakeSPNEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secmakespnex2"
---

## 공식 설명

> SecMakeSPNEx2 creates a service provider name string that can be used when it communicates with specific security service providers.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ksecdd.lib |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ServiceClass` | in | A pointer to a Unicode string that specifies the service class for the security service provider. |  |
| `ServiceName` | in | A pointer to a Unicode string that specifies the service name for the security service provider. |  |
| `InstanceName` | in, optional | A pointer to an optional Unicode string that specifies the instance name that is used to connect with the security service provider. |  |
| `InstancePort` | in, optional | Port number for an instance of the service. |  |
| `Referrer` | in, optional | Pointer to a constant null-terminated string that specifies the DNS name of the host that gave an IP address referral. |  |
| `InTargetInfo` | in, optional | A pointer to a null-terminated string that indicates the target of the context. |  |
| `Spn` | in, out | A pointer to a Unicode string that receives the security service provider name string that is created by this function. |  |
| `TotalSize` | out, optional | Pointer to a ULONG that receives the actual length of the SPN created, including the terminating null character. |  |
| `Allocate` | in | A Boolean variable that indicates if the memory that is used to store the Spn Unicode string should be allocated by this function. |  |
| `IsTargetInfoMarshaled` | in | A Boolean variable that indicates that the caller provided a marshaled InTargetInfo structure. |  |

## 반환값

SecMakeSPNEx2 returns STATUS_SUCCESS on success or one of the following error codes on failure. | Return code | Description | | ----------- | ----------- | | STATUS_BUFFER_OVERFLOW | The Allocate parameter was set to false and one of the following conditions occurred: (1) The Spn parameter was a…

## 출처

- Microsoft Learn: [SecMakeSPNEx2](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secmakespnex2)
