---
title: "MmDoesFileHaveUserWritableReferences"
ko: "사용자 쓰기 참조 여부 확인"
kind: function
summary: "MmDoesFileHaveUserWritableReferences 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmdoesfilehaveuserwritablereferences"
---

## 공식 설명

> Learn more about the MmDoesFileHaveUserWritableReferences function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionPointer` | in | Pointer to a SECTION_OBJECT_POINTERS structure that contains the file object's section object pointers. |  |

## 반환값

MmDoesFileHaveUserWritableReferences returns one of the following values. | Return value | Meaning | |--------------|---------| | 0 | The file object has no user-mapped sections.

## 출처

- Microsoft Learn: [MmDoesFileHaveUserWritableReferences](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmdoesfilehaveuserwritablereferences)
