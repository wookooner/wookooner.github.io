---
title: "NtSetInformationFile"
ko: "파일 정보 변경"
kind: function
aliases: ["ZwSetInformationFile", "FileRenameInformation", "FILE_RENAME_INFORMATION", "IopOpenLinkOrRenameTarget"]
summary: "열린 파일의 정보(이름, 크기, 삭제 표시 등)를 바꾸는 시스템 서비스. 이름 바꾸기에서는 대상 경로를 커널이 대신 연다."
defined_in: "ntoskrnl.exe · 시스템 서비스 (ZwSetInformationFile은 wdm.h)"
related: ["[[System call]]", "[[IoCreateFile]]", "[[IO_STATUS_BLOCK]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- `NtSetInformationFile(Handle, &IoStatus, Buffer, Length, FileInformationClass)`. 클래스 예: `FileRenameInformation`, `FileDispositionInformation`, `FileEndOfFileInformation`.
- 이름 바꾸기에서는 내부의 `IopOpenLinkOrRenameTarget`이 대상 경로를 `IoCreateFileEx`(INPC + 보통 IFAC + `IO_OPEN_TARGET_DIRECTORY`)로 연다. → [[IoCreateFile]]
- 커널 자신이 Initiator가 되는 예다. 원래 파일과 다른 볼륨으로는 옮길 수 없지만, 사용자는 **대상 전체 경로**를 지정할 수 있다. → [[Access mode mismatch]]

## 헷갈리는 점

- 정보 클래스마다 처리 경로가 완전히 다르다. 보안 분석은 클래스별로 해야 한다.

## 확인 방법

- `bp nt!IopOpenLinkOrRenameTarget` 후 이름 바꾸기 실행 → `kb`

## 공식 레퍼런스 (Microsoft Learn)

> The NtSetInformationFile routine in ntifs.h changes various kinds of information about a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to the file object. | [[NtCreateFile]], [[NtOpenFile]] |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `FileInformation` | in | Pointer to a buffer that contains the information to set for the file. |  |
| `Length` | in | The size, in bytes, of the FileInformation buffer. |  |
| `FileInformationClass` | in | The type of information, supplied in the buffer pointed to by FileInformation, to set for the file. | [[NtSetInformationFile]], [[ACCESS_MASK]], [[NtSetInformationFile]] |

### 반환값

NtSetInformationFile returns STATUS_SUCCESS or an appropriate error status.

### 출처

- Microsoft Learn: [NtSetInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationfile)
