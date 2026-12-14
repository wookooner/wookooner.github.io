---
title: "NtCreateFile"
ko: "NT 파일 생성·열기 서비스"
kind: "function"
aliases: []
summary: "객체 속성·접근 권한·생성 조건을 받아 파일 또는 장치를 열거나 만들고 핸들과 I/O 상태를 돌려준다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
decl: ntifs
---

## 어떻게 쓰이나

객체 속성·접근 권한·생성 조건을 받아 파일 또는 장치를 열거나 만들고 핸들과 I/O 상태를 돌려준다.

## 헷갈리는 점

Win32 CreateFile과 추상화 수준·매개변수·오류 반환 규약이 다르다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile).

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about the NtCreateFile function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | out | A pointer to a HANDLE variable that receives a handle to the file. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ACCESS_MASK]] |
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]] |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and other information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `AllocationSize` | in, optional | A pointer to a LARGE_INTEGER that contains the initial allocation size, in bytes, for a file that is created or overwritten. |  |
| `FileAttributes` | in | Specifies one or more FILE_ATTRIBUTE_*XXX* flags, which represent the file attributes to set if you create or overwrite a file. |  |
| `ShareAccess` | in | Type of share access, which is specified as zero or any combination of the following flags. \| *ShareAccess* flag \| Allows other threads to do this \| \| ------------------ \| ------------------------------- \| \|… |  |
| `CreateDisposition` | in | Specifies the action to perform if the file does or does not exist. *CreateDisposition* can be one of the values in the following table. \| *CreateDisposition* value \| Action if file exists \| Action if file does not… |  |
| `CreateOptions` | in | Specifies the options to apply when the driver creates or opens the file. | [[ZwClose]], [[ACCESS_MASK]], [[확장 속성 (EA)]] |
| `EaBuffer` | in, optional | For device and intermediate drivers, this parameter must be a NULL pointer. |  |
| `EaLength` | in | For device and intermediate drivers, this parameter must be zero. |  |

### 반환값

NtCreateFile returns STATUS_SUCCESS on success or an appropriate NTSTATUS error code on failure.

### 출처

- Microsoft Learn: [NtCreateFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatefile)
