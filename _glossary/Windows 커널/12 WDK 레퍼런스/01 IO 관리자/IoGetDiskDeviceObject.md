---
title: "IoGetDiskDeviceObject"
ko: "디스크 장치 객체 조회"
kind: function
summary: "IoGetDiskDeviceObject 루틴은 주어진 파일 시스템 볼륨 장치 객체와 연결된 디스크 장치 객체에 대한 포인터를 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdiskdeviceobject"
---

## 공식 설명

> The IoGetDiskDeviceObject routine retrieves a pointer to the disk device object associated with a given file system volume device object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 SP4 Update Rollup; Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileSystemDeviceObject` | in | A pointer to the file system device object. |  |
| `DiskDeviceObject` |  |  |  |

## 반환값

IoGetDiskDeviceObject returns one of the following status values: Return code Description STATUS_INVALID_PARAMETER One of the parameters passed to this function was invalid.

## 출처

- Microsoft Learn: [IoGetDiskDeviceObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdiskdeviceobject)
