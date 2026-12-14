---
title: "NtOpenFile"
ko: "기존 파일 열기 시스템 콜"
kind: function
aliases: ["ZwOpenFile"]
summary: "이미 있는 파일·장치를 여는 시스템 콜. NtCreateFile에서 만들기 관련 인자를 뺀 형태이고, 내부에서는 같은 IopCreateFile 경로를 탄다."
defined_in: 'ntoskrnl.exe · 익스포트, 사용자 모드는 ntdll.dll 스텁 (NtOpenFile은 ntifs.h, ZwOpenFile은 wdm.h)'
related: ["[[CreateFile]]", "[[IoCreateFile]]", "[[Nt vs Zw]]", "[[PreviousMode]]", "[[System call]]"]
status: draft
---

## 어떻게 쓰이나

- 인자: `FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions`. `NtCreateFile`에 `CreateDisposition = FILE_OPEN`을 준 것과 같은 효과다. → [[CreateFile]]
- 사용자 모드에서 부르면 PreviousMode = UserMode로 검사를 받는다.

## 헷갈리는 점

- 드라이버가 `ZwOpenFile`을 부르면 시스템 콜 전이를 흉내 내므로 PreviousMode가 KernelMode가 된다. 사용자 요청을 대신 여는 경우라면 [[OBJ_FORCE_ACCESS_CHECK]]를 넣어야 한다. → [[Nt vs Zw]]
- EA 버퍼, 파일 속성, 할당 크기 인자가 없다. 새로 만들거나 EA를 넘기려면 `NtCreateFile`을 쓴다.

## 확인 방법

- `bp nt!NtOpenFile`

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about the NtOpenFile routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | out | Pointer to a HANDLE variable that receives a handle to the file. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[NtCreateFile]], [[ACCESS_MASK]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]] |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `ShareAccess` | in | Specifies the type of share access for the file. | [[NtCreateFile]] |
| `OpenOptions` | in | Specifies the options to apply when opening the file. | [[NtCreateFile]] |

### 반환값

NtOpenFile returns STATUS_SUCCESS or the appropriate NTSTATUS error code.

### 출처

- Microsoft Learn: [NtOpenFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenfile)
