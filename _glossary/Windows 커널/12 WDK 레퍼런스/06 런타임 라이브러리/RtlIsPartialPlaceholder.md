---
title: "RtlIsPartialPlaceholder"
ko: "부분 플레이스홀더 확인"
kind: function
summary: "RtlIsPartialPlaceholder 루틴은 파일의 FileAttributes 및 ReparseTag 값을 기반으로 파일이나 디렉터리가 CloudFiles 플레이스홀더인지 판별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholder"
---

## 공식 설명

> The RtlIsPartialPlaceholder routine determines if a file or a directory is a CloudFiles placeholder, based on the FileAttributes and ReparseTag values of the file.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileAttributes` | in | Specifies the file attributes of a file or directory. |  |
| `ReparseTag` | in | The ReparseTag or EaSize of a file or directory. |  |

## 반환값

This function returns TRUE if the file or directory is a partial placeholder.

## 출처

- Microsoft Learn: [RtlIsPartialPlaceholder](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholder)
