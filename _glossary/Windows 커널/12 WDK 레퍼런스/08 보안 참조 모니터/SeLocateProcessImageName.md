---
title: "SeLocateProcessImageName"
ko: "프로세스 이미지 이름 찾기"
kind: function
summary: "SeLocateProcessImageName 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ExAllocatePool2]]", "[[ExAllocatePoolWithTag]]", "[[ExFreePool2]]", "[[ExFreePoolWithTag]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-selocateprocessimagename"
---

## 공식 설명

> Learn more about the SeLocateProcessImageName function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in/out |  |  |
| `pImageFileName` | out |  |  |

## 반환값

SeLocateProcessImageName returns an NTSTATUS value such as the following. | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The routine successfully returned the process image name. | | STATUS_NOT_FOUND | The routine could not find the process image name. |

## 출처

- Microsoft Learn: [SeLocateProcessImageName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-selocateprocessimagename)
