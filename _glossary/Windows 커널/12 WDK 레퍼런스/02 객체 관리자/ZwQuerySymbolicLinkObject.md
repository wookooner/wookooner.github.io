---
title: "ZwQuerySymbolicLinkObject"
ko: "심볼릭 링크 대상 조회"
kind: function
summary: "ZwQuerySymbolicLinkObject 루틴은 심볼릭 링크의 대상을 담은 유니코드 문자열을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ZwOpenSymbolicLinkObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerysymboliclinkobject"
---

## 공식 설명

> The ZwQuerySymbolicLinkObject routine returns a Unicode string that contains the target of a symbolic link.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LinkHandle` | in | Handle to the symbolic-link object that you want to query. | [[ZwOpenSymbolicLinkObject]] |
| `LinkTarget` | in, out | Pointer to an initialized Unicode string that receives the target of the symbolic link. |  |
| `ReturnedLength` | out, optional | contains the maximum number of bytes to copy into the Unicode string at *LinkTarget*. |  |

## 반환값

ZwQuerySymbolicLinkObject returns either STATUS_SUCCESS to indicate the routine completed without error or STATUS_BUFFER_TOO_SMALL if the Unicode string provided at *LinkTarget* is too small to hold the returned string.

## 출처

- Microsoft Learn: [ZwQuerySymbolicLinkObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerysymboliclinkobject)
