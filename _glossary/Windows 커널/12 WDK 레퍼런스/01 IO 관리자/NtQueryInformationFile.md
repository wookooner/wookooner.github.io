---
title: "NtQueryInformationFile"
ko: "파일 정보 조회"
kind: function
summary: "NtQueryInformationFile 루틴은 파일 객체에 대한 여러 종류의 정보를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[NtCreateFile]]", "[[NtQueryInformationByName]]", "[[NtSetInformationFile]]", "[[NtOpenFile]]", "[[IO_STATUS_BLOCK]]", "[[IoCreateFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryinformationfile"
---

## 공식 설명

> The NtQueryInformationFile routine returns various kinds of information about a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to a file object. | [[NtCreateFile]], [[NtOpenFile]] |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the operation. | [[IO_STATUS_BLOCK]] |
| `FileInformation` | out | Pointer to a caller-allocated buffer into which the routine writes the requested information about the file object. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by *FileInformation*. |  |
| `FileInformationClass` | in | Specifies the type of information to be returned about the file, in the buffer that *FileInformation* points to. | [[IoCreateFile]] |

## 반환값

NtQueryInformationFile returns STATUS_SUCCESS or an appropriate NTSTATUS error code.

## 출처

- Microsoft Learn: [NtQueryInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryinformationfile)
