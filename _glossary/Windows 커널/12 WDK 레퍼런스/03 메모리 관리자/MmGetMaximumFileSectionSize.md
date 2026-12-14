---
title: "MmGetMaximumFileSectionSize"
ko: "최대 파일 섹션 크기 반환"
kind: function
summary: "MmGetMaximumFileSectionSize는 현재 Windows 버전에서 가능한 파일 섹션의 최대 크기를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmgetmaximumfilesectionsize"
---

## 공식 설명

> The MmGetMaximumFileSectionSize returns the maximum possible size of a file section for the current version of Windows.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

The maximum file section size supported by the current version of Windows.

## 출처

- Microsoft Learn: [MmGetMaximumFileSectionSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmgetmaximumfilesectionsize)
