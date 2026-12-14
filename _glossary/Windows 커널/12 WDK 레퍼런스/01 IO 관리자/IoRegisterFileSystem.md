---
title: "IoRegisterFileSystem"
ko: "파일 시스템 등록"
kind: function
summary: "IoRegisterFileSystem 루틴은 파일 시스템의 제어 장치 객체를 전역 파일 시스템 큐에 추가한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfilesystem"
---

## 공식 설명

> The IoRegisterFileSystem routine adds a file system's control device object to the global file system queue.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the control device object for the file system. |  |

## 출처

- Microsoft Learn: [IoRegisterFileSystem](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfilesystem)
