---
title: "ZwSetVolumeInformationFile"
ko: "볼륨 정보 설정"
kind: function
summary: "ZwSetVolumeInformationFile 루틴은 지정한 파일, 디렉터리, 저장 장치 또는 볼륨과 연결된 볼륨의 정보를 수정한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetvolumeinformationfile"
---

## 공식 설명

> The ZwSetVolumeInformationFile routine modifies information about the volume associated with a given file, directory, storage device, or volume.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to a file object for an open file, directory, storage device, or volume whose volume information is to be modified. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the operation. |  |
| `FsInformation` | in | Pointer to a caller-allocated buffer containing the volume information to be modified. |  |
| `Length` | in | Size in bytes of the buffer pointed to by FsInformation. |  |
| `FsInformationClass` | in | Type of volume information to be set. |  |

## 반환값

ZwSetVolumeInformationFile returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: Return code Description STATUS_INFO_LENGTH_MISMATCH An invalid value was specified for Length.

## 출처

- Microsoft Learn: [ZwSetVolumeInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetvolumeinformationfile)
