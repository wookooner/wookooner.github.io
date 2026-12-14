---
title: "IoCreateStreamFileObjectEx2"
ko: "스트림 파일 객체 생성(확장2)"
kind: function
summary: "IoCreateStreamFileObjectEx2 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoCreateStreamFileObject]]", "[[IoCreateStreamFileObjectEx]]", "[[IoCreateStreamFileObjectLite]]", "[[ObDereferenceObject]]", "[[IO_CREATE_STREAM_FILE_OPTIONS]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex2"
---

## 공식 설명

> Learn more about the IoCreateStreamFileObjectEx2 routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CreateOptions` | in | Pointer a IO_CREATE_STREAM_FILE_OPTIONS structure containing the create options for the new stream file object. | [[IO_CREATE_STREAM_FILE_OPTIONS]] |
| `FileObject` | in, optional | Pointer to the file object to which the new stream file is related. |  |
| `DeviceObject` | in, optional | Pointer to a device object for the device on which the stream file is to be opened. |  |
| `StreamFileObject` | out | Pointer to a device object pointer to receive the stream file object. |  |
| `FileHandle` | out, optional | A pointer to a file handle for the stream on output. |  |

## 반환값

IoCreateStreamFileObjectEx2 returns a pointer to the newly created stream file object.

## 출처

- Microsoft Learn: [IoCreateStreamFileObjectEx2](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex2)
