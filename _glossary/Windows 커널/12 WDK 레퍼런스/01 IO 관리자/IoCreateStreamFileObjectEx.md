---
title: "IoCreateStreamFileObjectEx"
ko: "스트림 파일 객체 생성(확장)"
kind: function
summary: "IoCreateStreamFileObjectEx 루틴은 새 스트림 파일 객체를 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex"
---

## 공식 설명

> The IoCreateStreamFileObjectEx routine creates a new stream file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in, optional | Pointer to the file object to which the new stream file is related. |  |
| `DeviceObject` | in, optional | Pointer to a device object for the device on which the stream file is to be opened. |  |
| `FileHandle` | out, optional | A pointer to a file handle for the stream on output. |  |

## 반환값

IoCreateStreamFileObjectEx returns a pointer to the newly created stream file object.

## 출처

- Microsoft Learn: [IoCreateStreamFileObjectEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex)
