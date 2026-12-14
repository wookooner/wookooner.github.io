---
title: "RtlHashUnicodeString"
ko: "유니코드 문자열 해시 생성"
kind: function
summary: "RtlHashUnicodeString 루틴은 지정한 유니코드 문자열과 해시 알고리즘으로 해시 값을 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlhashunicodestring"
---

## 공식 설명

> The RtlHashUnicodeString routine creates a hash value from a given Unicode string and hash algorithm.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String` | in | A pointer to a UNICODE_STRING structure that contains the Unicode string to be converted to a hash value. |  |
| `CaseInSensitive` | in | Specifies whether to treat the Unicode string as case sensitive when computing the hash value. |  |
| `HashAlgorithm` | in | The hash algorithm to use. |  |
| `HashValue` | out | A pointer to a ULONG variable that receives the hash value. |  |

## 반환값

RtlHashUnicodeString returns STATUS_SUCCESS on success, or the appropriate NTSTATUS value on failure.

## 출처

- Microsoft Learn: [RtlHashUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlhashunicodestring)
