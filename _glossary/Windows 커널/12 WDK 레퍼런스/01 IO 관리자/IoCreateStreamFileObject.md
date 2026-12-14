---
title: "IoCreateStreamFileObject"
ko: "스트림 파일 객체 생성"
kind: function
summary: "IoCreateStreamFileObject 루틴은 새 스트림 파일 객체를 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobject"
---

## 공식 설명

> The IoCreateStreamFileObject routine creates a new stream file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in, optional | Pointer to the file object to which the new stream file is related. |  |
| `DeviceObject` | in, optional | Pointer to a device object for the device on which the stream file is to be opened. |  |

## 반환값

IoCreateStreamFileObject returns a pointer to the newly created stream file object.

## 출처

- Microsoft Learn: [IoCreateStreamFileObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobject)
