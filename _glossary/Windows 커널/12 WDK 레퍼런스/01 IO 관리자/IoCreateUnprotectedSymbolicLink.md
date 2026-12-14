---
title: "IoCreateUnprotectedSymbolicLink"
ko: "비보호 심볼릭 링크 생성"
kind: function
summary: "IoCreateUnprotectedSymbolicLink 루틴은 장치 객체 이름과 이에 대응하는 Win32에서 볼 수 있는 이름 사이에 보호되지 않는 심볼릭 링크를 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreateunprotectedsymboliclink"
---

## 공식 설명

> The IoCreateUnprotectedSymbolicLink routine sets up an unprotected symbolic link between a device object name and a corresponding Win32-visible name.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Supplies the symbolic link name as a Unicode string. |  |
| `DeviceName` | in | Supplies the name of the device object to which the symbolic link name refers. |  |

## 반환값

IoCreateUnprotectedSymbolicLink returns the final status of the operation.

## 출처

- Microsoft Learn: [IoCreateUnprotectedSymbolicLink](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreateunprotectedsymboliclink)
