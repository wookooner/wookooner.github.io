---
title: "미니필터"
ko: "파일 시스템 미니필터"
kind: framework
aliases: ["Minifilter driver", "FltMgr", "fltmgr.sys", "Filter Manager"]
summary: "파일 시스템 요청을 가로채는 필터 드라이버를 쉽게 만들게 해주는 필터 관리자(FltMgr) 모델."
defined_in: "fltmgr.sys · WDK (fltKernel.h)"
related: ["[[Device stack]]", "[[Driver]]", "[[IOCTL]]", "[[FltRegisterFilter]]"]
status: draft
---

## 어떻게 쓰이나

- `FltRegisterFilter`로 등록하고, 요청 종류별 사전(pre)/사후(post) 콜백을 단다.
- 필터 관리자 `fltmgr.sys`가 고도(altitude) 순서대로 미니필터를 부른다.
- 백신·EDR·암호화·백업 제품이 많이 쓴다. 사용자 모드와는 통신 포트(`FltCreateCommunicationPort`)로 대화한다.

## 헷갈리는 점

- 통신 포트의 보안 설명자·메시지 검증 부족이 취약점이 되는 사례가 있다(IOCTL과 비슷한 공격 표면).
- 함수 접두사는 `Flt`. → [[Function prefixes]]

## 확인 방법

- 명령: `fltmc filters`, `fltmc instances`; WinDbg: `!fltkd.filters`
