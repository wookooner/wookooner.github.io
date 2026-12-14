---
title: "IoDeleteSymbolicLink"
ko: "심볼릭 링크 삭제"
kind: function
summary: "시스템에서 심볼릭 링크를 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletesymboliclink"
---

## 공식 설명

> The IoDeleteSymbolicLink routine removes a symbolic link from the system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Pointer to a buffered Unicode string that is the user-visible name for the symbolic link. |  |

## 반환값

IoDeleteSymbolicLink returns STATUS_SUCCESS if the symbolic link object is deleted.

## 출처

- Microsoft Learn: [IoDeleteSymbolicLink](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodeletesymboliclink)
