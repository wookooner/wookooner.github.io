---
title: "testsigning"
ko: "테스트 서명 모드"
kind: setting
aliases: ["Test mode", "테스트 모드", "TESTSIGNING", "bcdedit /set testsigning on"]
summary: "테스트 서명된 드라이버의 로드를 허용하는 부팅 설정. 켜면 바탕화면 오른쪽 아래에 \"테스트 모드\"가 표시된다."
defined_in: "BCD 부팅 설정 (bcdedit)"
related: ["[[DSE]]", "[[Secure Boot]]", "[[Kernel debug settings]]", "[[HEVD]]"]
status: draft
---

## 어떻게 쓰이나

- 켜기: 관리자 명령 프롬프트에서 `bcdedit /set testsigning on` → 재부팅. 끄기: `bcdedit /set testsigning off`.
- 직접 만든 드라이버나 [[HEVD]] 같은 실습 드라이버를 VM에서 로드할 때 쓴다(자체 서명 인증서로 서명).
- [[Secure Boot]]가 켜져 있으면 설정할 수 없다.

## 헷갈리는 점

- testsigning은 [[DSE]]를 완전히 끄는 게 아니라 "테스트 인증서 서명도 허용"하는 것이다. 서명이 아예 없으면 여전히 로드되지 않는다.
- 연구용 VM 전용 설정이다. 실제 사용 PC에서 켜 두면 보호가 약해진다.

## 확인 방법

- `bcdedit /enum {current}`의 `testsigning Yes`
