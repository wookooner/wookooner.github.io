---
title: "ZwCreateFile"
ko: "Zw 파일 생성·열기 루틴"
kind: "function"
aliases: []
summary: "커널 코드가 파일 또는 장치의 생성·열기를 요청하는 WDK 루틴이다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

커널 코드가 파일 또는 장치의 생성·열기를 요청하는 WDK 루틴이다.

## 헷갈리는 점

Nt와 Zw 형태는 커널 호출자에서 인수 처리 규약이 다를 수 있다. Win32 CreateFile의 별칭이 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatefile).
