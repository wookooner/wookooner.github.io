---
title: "RtlIsValidOemCharacter"
ko: "유효한 OEM 문자 확인"
kind: function
summary: "RtlIsValidOemCharacter 루틴은 지정한 유니코드 문자를 유효한 OEM 문자로 매핑할 수 있는지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisvalidoemcharacter"
---

## 공식 설명

> The RtlIsValidOemCharacter routine determines if the specified Unicode character can be mapped to a valid OEM character.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Char` | in, out | Pointer to the character. |  |

## 반환값

RtlIsValidOemCharacter returns TRUE if the character can be mapped to a valid OEM character, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlIsValidOemCharacter](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisvalidoemcharacter)
