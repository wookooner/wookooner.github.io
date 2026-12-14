---
title: "IoGetInitiatorProcess"
ko: "생성 시작 프로세스 조회"
kind: function
summary: "IoGetInitiatorProcess 루틴은 파일 객체 생성을 시작한 프로세스가 생성을 발행하는 프로세스와 다른 경우 그 프로세스를 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetinitiatorprocess"
---

## 공식 설명

> The IoGetInitiatorProcess routine retrieves the process which initiated the creation of a file object if different than the process which is issuing the create.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | The file object from which to retrieve the initiator process. |  |

## 반환값

NULL if there is no initiator process.

## 출처

- Microsoft Learn: [IoGetInitiatorProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetinitiatorprocess)
