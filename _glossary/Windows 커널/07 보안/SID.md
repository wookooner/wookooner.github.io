---
title: "SID"
ko: "보안 식별자"
kind: struct
aliases: ["Security Identifier", "보안 식별자", "S-1-5-18"]
summary: "Security Identifier. 사용자, 그룹, 컴퓨터, 무결성 수준 등을 고유하게 가리키는 식별자."
defined_in: "Windows 보안 모델 · 구조체 _SID (winnt.h)"
related: ["[[TOKEN]]", "[[Security descriptor]]", "[[Integrity level]]", "[[SYSTEM account]]", "[[RID]]"]
status: draft
---

## 어떻게 쓰이나

- 문자열 형식 `S-1-5-21-…-1001`. 끝 번호(RID)가 계정을 구분한다.
- 잘 알려진 SID: `S-1-5-18`(SYSTEM), `S-1-5-19`(LocalService), `S-1-5-20`(NetworkService), `S-1-5-32-544`(Administrators), `S-1-1-0`(Everyone).
- [[TOKEN|토큰]]에 사용자·그룹 SID가 들어 있고, [[Security descriptor|보안 설명자]]의 ACE가 SID로 허용·거부를 적는다.
- 무결성 수준도 SID로 표현한다(`S-1-16-8192` = Medium). → [[Integrity level]]

## 헷갈리는 점

- 계정 이름은 바뀔 수 있지만 SID는 그대로다. 권한 판단은 이름이 아니라 SID로.

## 확인 방법

- 명령: `whoami /user /groups`; WinDbg: `!sid <주소>`
