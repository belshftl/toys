	.option norelax
	.text

# -----------------------------------------------
# one of every instruction
# rd=x5, rs1=x6, rs2=x7

# LOAD
	lb      x5, 16(x6)
	lh      x5, 16(x6)
	lw      x5, 16(x6)
	ld      x5, 16(x6)
	lbu     x5, 16(x6)
	lhu     x5, 16(x6)
	lwu     x5, 16(x6)

# MISC-MEM
	fence   iorw, iorw
	fence.tso

# OP-IMM
	addi    x5, x6, 16
	slti    x5, x6, 16
	sltiu   x5, x6, 16
	xori    x5, x6, 16
	ori     x5, x6, 16
	andi    x5, x6, 16
	slli    x5, x6, 16
	srli    x5, x6, 16
	srai    x5, x6, 16

# AUIPC
	auipc   x5, 0x12345

# OP-IMM-32
	addiw   x5, x6, 16
	slliw   x5, x6, 16
	srliw   x5, x6, 16
	sraiw   x5, x6, 16

# STORE
	sb      x7, 16(x6)
	sh      x7, 16(x6)
	sw      x7, 16(x6)
	sd      x7, 16(x6)

# AMO (A extension)
	lr.w       x5, (x6)
	sc.w       x5, x7, (x6)
	amoswap.w  x5, x7, (x6)
	amoadd.w   x5, x7, (x6)
	amoxor.w   x5, x7, (x6)
	amoand.w   x5, x7, (x6)
	amoor.w    x5, x7, (x6)
	amomin.w   x5, x7, (x6)
	amomax.w   x5, x7, (x6)
	amominu.w  x5, x7, (x6)
	amomaxu.w  x5, x7, (x6)
	lr.d       x5, (x6)
	sc.d       x5, x7, (x6)
	amoswap.d  x5, x7, (x6)
	amoadd.d   x5, x7, (x6)
	amoxor.d   x5, x7, (x6)
	amoand.d   x5, x7, (x6)
	amoor.d    x5, x7, (x6)
	amomin.d   x5, x7, (x6)
	amomax.d   x5, x7, (x6)
	amominu.d  x5, x7, (x6)
	amomaxu.d  x5, x7, (x6)

# OP
	add     x5, x6, x7
	sub     x5, x6, x7
	sll     x5, x6, x7
	slt     x5, x6, x7
	sltu    x5, x6, x7
	xor     x5, x6, x7
	srl     x5, x6, x7
	sra     x5, x6, x7
	or      x5, x6, x7
	and     x5, x6, x7

# OP (M extension)
	mul     x5, x6, x7
	mulh    x5, x6, x7
	mulhsu  x5, x6, x7
	mulhu   x5, x6, x7
	div     x5, x6, x7
	divu    x5, x6, x7
	rem     x5, x6, x7
	remu    x5, x6, x7

# LUI
	lui     x5, 0x12345

# OP-32
	addw    x5, x6, x7
	subw    x5, x6, x7
	sllw    x5, x6, x7
	srlw    x5, x6, x7
	sraw    x5, x6, x7

# OP-32 (M extension)
	mulw    x5, x6, x7
	divw    x5, x6, x7
	divuw   x5, x6, x7
	remw    x5, x6, x7
	remuw   x5, x6, x7

# BRANCH
	beq     x6, x7, . + 16
	bne     x6, x7, . + 16
	blt     x6, x7, . + 16
	bge     x6, x7, . + 16
	bltu    x6, x7, . + 16
	bgeu    x6, x7, . + 16

# JALR
	jalr    x5, 16(x6)

# JAL
	jal     x5, . + 16

# SYSTEM
	ecall
	ebreak

# -----------------------------------------------
# edge cases

# backwards jump that goes below pc=0
	jal     x5, . - 356

# register field extremes (x0 and x31)
	add     x0, x6, x7
	add     x31, x6, x7
	add     x5, x0, x7
	add     x5, x31, x7
	add     x5, x6, x0
	add     x5, x6, x31
	ld      x31, 16(x0)
	sd      x31, 16(x0)
	sd      x0, 16(x31)
	beq     x0, x31, . + 16
	beq     x31, x0, . + 16
	jalr    x31, 0(x31)
	jal     x0, . + 16
	jal     x31, . + 16
	lui     x31, 0x12345

# i-type imm limits
	addi    x5, x6, -2048
	addi    x5, x6, 2047
	addi    x5, x6, -1
	addi    x5, x6, 0
	addiw   x5, x6, -2048
	addiw   x5, x6, 2047
	sltiu   x5, x6, -1
	xori    x5, x6, -1
	ld      x5, -2048(x6)
	ld      x5, 2047(x6)
	lw      x5, -1(x6)
	jalr    x5, -2048(x6)
	jalr    x5, 2047(x6)
	jalr    x5, 0(x6)

# u-type imm limits
	lui     x5, 0
	lui     x5, 1
	lui     x5, 0x7ffff
	lui     x5, 0x80000
	lui     x5, 0xfffff
	auipc   x5, 0
	auipc   x5, 0x80000
	auipc   x5, 0xfffff

# s-type immediates
	sd      x7, 0(x6)
	sd      x7, -1(x6)          # all bits
	sd      x7, 2047(x6)        # max
	sd      x7, -2048(x6)       # min, imm[11] only
	sd      x7, 31(x6)          # imm[4:0] only
	sd      x7, 32(x6)          # imm[5] only
	sd      x7, -32(x6)         # imm[11:5] only
	sd      x7, 1365(x6)        # 0x555
	sd      x7, -1366(x6)       # 0xaaa

# b-type immediates
	beq     x6, x7, . + 0
	beq     x6, x7, . + 2       # imm[1] only
	beq     x6, x7, . - 2       # all bits
	beq     x6, x7, . + 4094    # max
	beq     x6, x7, . - 4096    # min, imm[12] only
	beq     x6, x7, . + 2048    # imm[11] only
	beq     x6, x7, . + 30      # imm[4:1] only
	beq     x6, x7, . + 2016    # imm[10:5] only
	beq     x6, x7, . + 2730    # 0x0aaa
	beq     x6, x7, . - 2732    # 0x1554

# j-type immediates
	jal     x5, . + 0
	jal     x5, . + 2           # imm[1] only
	jal     x5, . - 2           # all bits
	jal     x5, . + 1048574     # max
	jal     x5, . - 1048576     # min, imm[20] only
	jal     x5, . + 2046        # imm[10:1] only
	jal     x5, . + 2048        # imm[11] only
	jal     x5, . + 4096        # imm[12] only
	jal     x5, . + 1044480     # imm[19:12] only
	jal     x5, . + 699050      # 0x0aaaaa
	jal     x5, . - 699052      # 0x155554

# shift amounts
	slli    x5, x6, 0
	slli    x5, x6, 31
	slli    x5, x6, 32
	slli    x5, x6, 63
	srli    x5, x6, 0
	srli    x5, x6, 31
	srli    x5, x6, 32
	srli    x5, x6, 63
	srai    x5, x6, 0
	srai    x5, x6, 31
	srai    x5, x6, 32
	srai    x5, x6, 63
	slliw   x5, x6, 0
	slliw   x5, x6, 31
	srliw   x5, x6, 0
	srliw   x5, x6, 31
	sraiw   x5, x6, 0
	sraiw   x5, x6, 31

# fence pred/succ combinations
	fence   iorw, 0
	fence   0, iorw
	fence   i, o
	fence   o, i
	fence   r, w
	fence   w, r
	fence   io, rw
	fence   rw, io
	fence   iw, or
	fence   ir, ow
	fence   0, 0

# aq/rl combinations
	lr.w.aq         x5, (x6)
	lr.w.rl         x5, (x6)
	lr.w.aqrl       x5, (x6)
	lr.d.aq         x5, (x6)
	lr.d.rl         x5, (x6)
	lr.d.aqrl       x5, (x6)
	sc.w.aq         x5, x7, (x6)
	sc.w.rl         x5, x7, (x6)
	sc.w.aqrl       x5, x7, (x6)
	sc.d.aq         x5, x7, (x6)
	sc.d.rl         x5, x7, (x6)
	sc.d.aqrl       x5, x7, (x6)
	amoadd.w.aq     x5, x7, (x6)
	amoadd.w.rl     x5, x7, (x6)
	amoadd.w.aqrl   x5, x7, (x6)
	amoadd.d.aq     x5, x7, (x6)
	amoadd.d.rl     x5, x7, (x6)
	amoadd.d.aqrl   x5, x7, (x6)
	amomaxu.d.aqrl  x5, x7, (x6)

# A extension register field extremes (x0 and x31)
	lr.w            x0, (x6)
	lr.w            x31, (x6)
	lr.d            x5, (x0)
	lr.d            x5, (x31)
	sc.w            x0, x7, (x6)
	sc.w            x31, x7, (x6)
	sc.d            x5, x0, (x6)
	sc.d            x5, x31, (x6)
	amoswap.w       x0, x7, (x6)
	amoswap.w       x31, x7, (x6)
	amoswap.w       x5, x0, (x6)
	amoswap.w       x5, x31, (x6)
	amoswap.d       x5, x7, (x0)
	amoswap.d       x5, x7, (x31)
	amoadd.w        x0, x0, (x0)
	amomaxu.d.aqrl  x31, x31, (x31)
