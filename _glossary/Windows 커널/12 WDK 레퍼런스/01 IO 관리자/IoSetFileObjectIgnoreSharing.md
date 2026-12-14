---
title: "IoSetFileObjectIgnoreSharing"
ko: "공유 검사 무시 설정"
kind: function
summary: "IoSetFileObjectIgnoreSharing 루틴은 파일 객체가 파일 공유 액세스 검사를 무시하도록 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetfileobjectignoresharing"
---

## 공식 설명

> The IoSetFileObjectIgnoreSharing routine sets a file object to ignore file sharing access checks.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |

## 반환값

IoSetFileObjectIgnoreSharing returns STATUS_SUCCESS or an appropriate NTSTATUS code such as one of the following: | Return code | Description | |--|--| | STATUS_NOT_FOUND | The option information for *FileObject* was not found.

## 출처

- Microsoft Learn: [IoSetFileObjectIgnoreSharing](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetfileobjectignoresharing)
