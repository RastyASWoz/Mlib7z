"""Independent physical-partition locations and tag repair for UDF tests."""
import struct
def crc16(data):
    crc=0
    for byte in data:
        crc^=byte<<8
        for _ in range(8):crc=((crc<<1)^(0x1021 if crc&0x8000 else 0))&65535
    return crc
def repair(image,offset):
    length=struct.unpack_from("<H",image,offset+10)[0];struct.pack_into("<H",image,offset+8,crc16(image[offset+16:offset+16+length]));image[offset+4]=sum(image[offset+i] for i in range(16) if i!=4)&255
def layout(image,block=2048):
    anchor=256*block;location=struct.unpack_from("<I",image,anchor+20)[0];partition=lvd=None
    for i in range(64):
        offset=(location+i)*block;kind=struct.unpack_from("<H",image,offset)[0]
        if kind==5:partition=struct.unpack_from("<I",image,offset+188)[0]
        if kind==6:lvd=offset
        if kind==8:break
    assert partition is not None and lvd is not None
    fsd=(partition+struct.unpack_from("<I",image,lvd+252)[0])*block;root=(partition+struct.unpack_from("<I",image,fsd+404)[0])*block
    return {"block":block,"partition":partition,"lvd":lvd,"fsd":fsd,"root":root}
def allocation(image,offset):
    tag=struct.unpack_from("<H",image,offset)[0];assert tag in (261,266);base=216 if tag==266 else 176
    size=struct.unpack_from("<Q",image,offset+56)[0];ea,count=struct.unpack_from("<II",image,offset+base-8);kind=struct.unpack_from("<H",image,offset+34)[0]&7
    return offset+base+ea,count,kind,size
def directory(image,info,entry):
    start,count,kind,size=allocation(image,entry);parts=[]
    if kind==3:parts=[(start,size)]
    else:
        width=8 if kind==0 else 16
        for offset in range(start,start+count,width):
            length,block=struct.unpack_from("<II",image,offset);parts.append(((info["partition"]+block)*info["block"],length&0x3FFFFFFF))
    data=b"".join(image[start:start+length] for start,length in parts)[:size];offset=0;result=[]
    while offset<len(data):
        name=data[offset+19];implementation=struct.unpack_from("<H",data,offset+36)[0];length=(38+name+implementation+3)&~3
        logical=offset
        for physical,count in parts:
            if logical<count:position=physical+logical;break
            logical-=count
        if not data[offset+18]&8:result.append((position,(info["partition"]+struct.unpack_from("<I",data,offset+24)[0])*info["block"]))
        offset+=length
    return result
