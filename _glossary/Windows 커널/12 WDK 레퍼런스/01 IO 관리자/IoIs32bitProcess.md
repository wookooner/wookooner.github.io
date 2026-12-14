---
title: "IoIs32bitProcess"
ko: "32비트 프로세스 여부 확인"
kind: function
summary: "IoIs32bitProcess 루틴은 현재 I/O 요청을 시작한 주체가 32비트 사용자 모드 애플리케이션인지 확인한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iois32bitprocess"
---

## 공식 설명

> The IoIs32bitProcess routine checks whether the originator of the current I/O request is a 32-bit user-mode application.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in 64-bit versions of Microsoft Windows XP and later 64-bit versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, optional | Optional pointer to the IRP containing the current I/O request. |  |

## 반환값

IoIs32bitProcess returns TRUE if the originator of the current I/O request is a 32-bit user-mode process.

## 출처

- Microsoft Learn: [IoIs32bitProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iois32bitprocess)
