---
title: "RtlGUIDFromString"
ko: "문자열을 GUID로 변환"
kind: function
summary: "RtlGUIDFromString 루틴은 지정한 유니코드 문자열을 바이너리 형식의 GUID로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlguidfromstring"
---

## 공식 설명

> The RtlGUIDFromString routine converts the given Unicode string to a GUID in binary format.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `GuidString` | in | Pointer to the buffered Unicode string to be converted to a GUID. |  |
| `Guid` | out | Pointer to a caller-supplied variable in which the GUID is returned. |  |

## 반환값

If the conversion succeeds, RtlGUIDFromString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlGUIDFromString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlguidfromstring)
