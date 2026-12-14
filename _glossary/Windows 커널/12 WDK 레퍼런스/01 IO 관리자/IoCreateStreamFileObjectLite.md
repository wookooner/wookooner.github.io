---
title: "IoCreateStreamFileObjectLite"
ko: "스트림 파일 객체 생성(경량)"
kind: function
summary: "IoCreateStreamFileObjectLite 루틴은 새 스트림 파일 객체를 생성하지만 파일 시스템 드라이버 스택에 IRP_MJ_CLEANUP 요청이 전송되도록 하지는 않는다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectlite"
---

## 공식 설명

> The IoCreateStreamFileObjectLite routine creates a new stream file object, but does not cause an IRP_MJ_CLEANUP request to be sent to the file system driver stack.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in, optional | A pointer to the file object to which the new stream file is related. |  |
| `DeviceObject` | in, optional | A pointer to a device object for the device on which the stream file is to be opened. |  |

## 반환값

IoCreateStreamFileObjectLite returns a pointer to the newly created stream file object.

## 출처

- Microsoft Learn: [IoCreateStreamFileObjectLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectlite)
