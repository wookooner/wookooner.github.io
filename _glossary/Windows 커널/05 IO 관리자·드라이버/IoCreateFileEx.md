---
title: "IoCreateFileEx"
ko: "확장 I/O 생성 문맥을 받는 파일 열기"
kind: "function"
aliases: []
summary: "추가 생성 매개변수 및 대상 지정 등에 쓰는 드라이버 생성 문맥을 함께 전달할 수 있는 커널 루틴이다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
decl: ntddk
---

## 어떻게 쓰이나

추가 생성 매개변수 및 대상 지정 등에 쓰는 드라이버 생성 문맥을 함께 전달할 수 있는 커널 루틴이다.

## 헷갈리는 점

사용자 모드 CreateFile에 단순히 Ex 접미사를 붙인 함수가 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 프로세스와 스레드](https://learn.microsoft.com/en-us/windows/win32/procthread/processes-and-threads).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCreateFileEx routine either causes a new file or directory to be created, or opens an existing file, device, directory, or volume and gives the caller a handle for the file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | out | A pointer to a variable that receives the file handle if the call is successful. | [[ZwClose]], [[ZwClose]] |
| `DesiredAccess` | in | A bitmask of flags (see ACCESS_MASK) that specifies the type of access that the caller requires to the file or directory. | [[ACL]], [[ACCESS_MASK]], [[DACL]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure already initialized by the InitializeObjectAttributes routine. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |
| `IoStatusBlock` | out | Pointer to a variable of type IO_STATUS_BLOCK that receives the final completion status and information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `AllocationSize` | in, optional | Optionally specifies the initial allocation size, in bytes, for the file. |  |
| `FileAttributes` | in | Explicitly specified attributes are applied only when the file is created, superseded, or, in some cases, overwritten. |  |
| `ShareAccess` | in | Specifies the type of share access to the file that the caller would like, as zero, or one, or a combination of the following flags. |  |
| `Disposition` | in | Value that determines how the file should be handled when the file already exists. *Disposition* can be one of the following. \| Value \| Meaning \| \|---\|---\| \| FILE_SUPERSEDE \| If the file already exists, replace it with… |  |
| `CreateOptions` | in | Specifies the options to be applied when creating or opening the file, as a compatible combination of the following flags. \| *CreateOptions* flag \| Meaning \| \|---\|---\| \| FILE_DIRECTORY_FILE (0x00000001) \| The file… |  |
| `EaBuffer` | in, optional | A pointer to a caller-supplied variable of type FILE_FULL_EA_INFORMATION that contains extended attribute (EA) information to be applied to the file. | [[확장 속성 (EA)]] |
| `EaLength` | in | Length, in bytes, of *EaBuffer*. |  |
| `CreateFileType` | in | Drivers must set this parameter to CreateFileTypeNone. |  |
| `InternalParameters` | in, optional | Drivers must set this parameter to NULL. |  |
| `Options` | in | Specifies options to be used during the generation of the create request. | [[리파스 포인트]] |
| `DriverContext` | in, optional | An optional pointer to an IO_DRIVER_CREATE_CONTEXT structure that was previously initialized by the IoInitializeDriverCreateContext routine. | [[IO_DRIVER_CREATE_CONTEXT]], [[IoInitializeDriverCreateContext]], [[IoCreateFile]] |

### 반환값

IoCreateFileEx either returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following. | Return code | Description | |---|---| | STATUS_INVALID_DEVICE_OBJECT_PARAMETER | IoCreateFileEx returns this status value if the *DriverContext* parameter is not NULL and if the specified…

### 출처

- Microsoft Learn: [IoCreateFileEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefileex)
