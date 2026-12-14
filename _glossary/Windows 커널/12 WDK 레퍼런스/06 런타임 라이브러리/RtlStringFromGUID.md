---
title: "RtlStringFromGUID"
ko: "GUID를 문자열로 변환"
kind: function
summary: "RtlStringFromGUID 루틴은 주어진 GUID를 이진 형식에서 유니코드 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlstringfromguid"
---

## 공식 설명

> The RtlStringFromGUID routine converts a given GUID from binary format into a Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Guid` | in | Specifies the binary-format GUID to convert. |  |
| `GuidString` | out | Pointer to a caller-supplied variable in which a pointer to the converted GUID string is returned. |  |

## 반환값

If the conversion succeeds, RtlStringFromGUID returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlStringFromGUID](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlstringfromguid)
