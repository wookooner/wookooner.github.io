---
title: "ZwDuplicateToken"
ko: "토큰 복제"
kind: function
summary: "ZwDuplicateToken 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[ZwClose]]", "[[보안 설명자]]", "[[OBJECT_ATTRIBUTES]]", "[[TOKEN_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken"
---

## 공식 설명

> Learn more about the ZwDuplicateToken function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ExistingTokenHandle` | in | A handle to an existing access token that was opened with the TOKEN_DUPLICATE access right. |  |
| `DesiredAccess` | in | Bitmask that specifies the requested access rights for the new token. | [[보안 설명자]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that describes the requested properties for the new token. | [[OBJECT_ATTRIBUTES]] |
| `EffectiveOnly` | in | A Boolean value that indicates whether the entire existing token should be duplicated into the new token or just the effective (currently enabled) part of the token. |  |
| `TokenType` | in | Specifies one of the following values from the TOKEN_TYPE enumeration. \| Value \| Meaning \| \| ----- \| ------- \| \| TokenPrimary \| The new token is a primary token. | [[TOKEN_TYPE]] |
| `NewTokenHandle` | out | A pointer to a caller-allocated variable, of type HANDLE, that receives a handle to the new token. |  |

## 반환값

ZwDuplicateToken returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ZwDuplicateToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken)
