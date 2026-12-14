---
title: "IoReplaceFileObjectName"
ko: "파일 객체 이름 교체"
kind: function
summary: "IoReplaceFileObjectName 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreplacefileobjectname"
---

## 공식 설명

> Learn more about the IoReplaceFileObjectName routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object whose file name is being replaced. |  |
| `NewFileName` | in | Pointer to the string buffer for the new name for the file object. |  |
| `FileNameLength` | in | Length, in bytes, of the new name for the file object. |  |

## 반환값

Returns STATUS_SUCCESS or one of the following NTSTATUS values otherwise: | Return code | Description | | ----------- | ----------- | | STATUS_INVALID_PARAMETER | The provided file object doesn't have a name to replace. | | STATUS_INSUFFICIENT_RESOURCES | Inadequate memory is available to allocate…

## 출처

- Microsoft Learn: [IoReplaceFileObjectName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreplacefileobjectname)
