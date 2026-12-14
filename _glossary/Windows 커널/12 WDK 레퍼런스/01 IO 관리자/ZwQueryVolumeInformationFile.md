---
title: "ZwQueryVolumeInformationFile"
ko: "볼륨 정보 조회"
kind: function
summary: "이 루틴은 지정한 파일, 디렉터리, 저장 장치 또는 볼륨과 연결된 볼륨에 대한 정보를 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[NtCreateFile]]", "[[NtOpenFile]]", "[[NtQueryInformationFile]]", "[[NtSetInformationFile]]", "[[ZwSetVolumeInformationFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryvolumeinformationfile"
---

## 공식 설명

> Learn how this routine retrieves information about the volume associated with a given file, directory, storage device, or volume.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle to a file object returned by ZwCreateFile or ZwOpenFile for an open file, directory, storage device, or volume for which volume information is being requested. | [[NtCreateFile]], [[NtOpenFile]] |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the query operation. | [[IO_STATUS_BLOCK]] |
| `FsInformation` | out | A pointer to a caller-allocated buffer that receives the desired information about the volume. |  |
| `Length` | in | Size in bytes of the buffer pointed to by *FsInformation*. |  |
| `FsInformationClass` | in | Type of information to be returned about the volume. |  |

## 반환값

ZwQueryVolumeInformationFile returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwQueryVolumeInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryvolumeinformationfile)
