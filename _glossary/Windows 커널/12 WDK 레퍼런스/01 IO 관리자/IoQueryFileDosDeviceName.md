---
title: "IoQueryFileDosDeviceName"
ko: "파일 MS-DOS 장치 이름 조회"
kind: function
summary: "IoQueryFileDosDeviceName 루틴은 파일의 MS-DOS 장치 이름을 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryfiledosdevicename"
---

## 공식 설명

> The IoQueryFileDosDeviceName routine retrieves an MS-DOS device name for a file.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available starting withWindows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to a file object for the file. |  |
| `ObjectNameInformation` | out | A returned pointer to a newly allocated OBJECT_NAME_INFORMATION structure. |  |

## 반환값

IoQueryFileDosDeviceName returns STATUS_SUCCESS or an error NTSTATUS value, such as STATUS_INSUFFICIENT_RESOURCES.

## 출처

- Microsoft Learn: [IoQueryFileDosDeviceName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryfiledosdevicename)
