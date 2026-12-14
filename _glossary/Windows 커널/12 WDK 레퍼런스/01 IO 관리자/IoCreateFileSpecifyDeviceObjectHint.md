---
title: "IoCreateFileSpecifyDeviceObjectHint"
ko: "지정 장치 아래로만 create 요청"
kind: function
summary: "파일 시스템 필터 드라이버가 지정한 장치 객체 아래의 필터와 파일 시스템에만 create 요청을 보낼 때 쓴다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[ACL]]", "[[확장 속성 (EA)]]", "[[IO_DRIVER_CREATE_CONTEXT]]", "[[IoCheckEaBufferValidity]]", "[[IoCreateFile]]", "[[IoCreateFileEx]]", "[[ZwClose]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtReadFile]]", "[[NtSetInformationFile]]", "[[NtWriteFile]]", "[[DEVICE_OBJECT]]", "[[DACL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefilespecifydeviceobjecthint"
---

## 공식 설명

> The IoCreateFileSpecifyDeviceObjectHint routine is used by file system filter drivers to send a create request only to the filters below a specified device object and to the file system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | out | A pointer to a variable that receives a handle for the file object if this call is successful. |  |
| `DesiredAccess` | in | A bitmask of flags that specify the type of access that the caller requires to the file or directory. | [[ACL]], [[DACL]] |
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure already initialized by the InitializeObjectAttributes routine. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `AllocationSize` | in, optional | Optionally specifies the initial allocation size, in bytes, for the file. |  |
| `FileAttributes` | in | Explicitly specified attributes are applied only when the file is created, superseded, or, in some cases, overwritten. |  |
| `ShareAccess` | in | Specifies the type of share access to the file that the caller would like, as zero, or one, or a combination of the following flags. |  |
| `Disposition` | in | Specifies a value that determines the action to be taken, depending on whether the file already exists. |  |
| `CreateOptions` | in | Specifies the options to be applied when creating or opening the file. | [[ZwClose]] |
| `EaBuffer` | in, optional | A pointer to a caller-supplied FILE_FULL_EA_INFORMATION-structured buffer containing extended attribute (EA) information to be applied to the file. | [[확장 속성 (EA)]] |
| `EaLength` | in | The length, in bytes, of *EaBuffer*. |  |
| `CreateFileType` | in | Drivers must set this parameter to CreateFileTypeNone. |  |
| `InternalParameters` | in, optional | Drivers must set this parameter to NULL. |  |
| `Options` | in | Specifies options to be used during the creation of the create request. |  |
| `DeviceObject` | in, optional | A pointer to the device object to which the create request is to be sent. |  |

## 반환값

IoCreateFileSpecifyDeviceObjectHint returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: | Return code | Description | |---|---| | STATUS_INVALID_DEVICE_OBJECT_PARAMETER | The specified *DeviceObject* is not attached to the file system driver stack for the volume…

## 출처

- Microsoft Learn: [IoCreateFileSpecifyDeviceObjectHint](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefilespecifydeviceobjecthint)
