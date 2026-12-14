---
title: "RtlCreateSystemVolumeInformationFolder"
ko: "System Volume Information 폴더 생성"
kind: function
summary: "RtlCreateSystemVolumeInformationFolder 루틴은 파일 시스템 볼륨에 \"System Volume Information\" 폴더가 있는지 확인한다. 폴더가 없으면 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreatesystemvolumeinformationfolder"
---

## 공식 설명

> The RtlCreateSystemVolumeInformationFolder routine verifies the existence of the &#0034;System Volume Information&#0034; folder on a file system volume. If the folder is not present, then the folder is created.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VolumeRootPath` | in | A pointer to a path to the root of the volume. |  |

## 반환값

The RtlCreateSystemVolumeInformationFolder routine returns STATUS_SUCCESS or an appropriate error status representing the final completion status of the operation.

## 출처

- Microsoft Learn: [RtlCreateSystemVolumeInformationFolder](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreatesystemvolumeinformationfolder)
