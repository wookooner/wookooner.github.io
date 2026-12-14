---
title: "IoGetDeviceDirectory"
ko: "장치별 디렉터리 핸들 조회"
kind: function
summary: "지정한 드라이버 객체에 고유한, 드라이버가 파일을 읽고 쓸 수 있는 디스크 디렉터리의 핸들을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[NtOpenFile]]", "[[ZwCreateFile]]", "[[ZwClose]]", "[[IO_STATUS_BLOCK]]", "[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicedirectory"
---

## 공식 설명

> Returns a handle to a directory on disk specific to the specified driver object where the driver can read and write files.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | _In_ | A pointer to the physical device object being queried in the device stack of a particular device instance. | [[DEVICE_OBJECT]] |
| `DirectoryType` | _In_ | A _DEVICE_DIRECTORY_TYPE-type value that indicates the type of requested directory. |  |
| `Flags` | _In_ | Must be 0. |  |
| `Reserved` | _In_ | Reserved. |  |
| `DeviceDirectoryHandle` | _Out_ | A pointer to a variable that receives a HANDLE to the requested device directory. |  |

## 반환값

Returns an appropriate NTSTATUS value.

## 출처

- Microsoft Learn: [IoGetDeviceDirectory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicedirectory)
