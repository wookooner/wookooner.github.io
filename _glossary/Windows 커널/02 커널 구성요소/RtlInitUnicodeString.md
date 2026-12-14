---
title: "RtlInitUnicodeString"
ko: "유니코드 문자열 기술자 초기화"
kind: "function"
aliases: []
summary: "호출자가 준 원본 문자열을 참조하도록 UNICODE_STRING의 길이와 버퍼를 설정한다."
defined_in: "Windows 문자열 지원"
related: ["[[UNICODE_STRING]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

호출자가 준 원본 문자열을 참조하도록 UNICODE_STRING의 길이와 버퍼를 설정한다.

## 헷갈리는 점

원본 내용을 담을 독립 버퍼를 새로 할당하거나 복제하는 동작이 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [Windows 데이터 형식](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types).

## 공식 레퍼런스 (Microsoft Learn)

> For more information, see the WdmlibRtlInitUnicodeStringEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | For more information, see  the Remarks section of the WdmlibRtlInitUnicodeStringEx  function. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | For more information, see the WdmlibRtlInitUnicodeStringEx function. |  |
| `SourceString` | in, optional | For more information, see the WdmlibRtlInitUnicodeStringEx function. |  |

### 반환값

For more information, see the WdmlibRtlInitUnicodeStringEx function.

### 출처

- Microsoft Learn: [RtlInitUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitunicodestring)
