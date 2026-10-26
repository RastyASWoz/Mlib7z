"""Independent wire helpers for repaired NTFS metadata mutations."""
import struct

def attributes(record):
    offset=struct.unpack_from("<H",record,20)[0]
    while offset+24<=len(record):
        kind,length=struct.unpack_from("<II",record,offset)
        if kind==0xFFFFFFFF:return
        assert length>=24
        yield offset,kind
        offset+=length

def runs(attribute):
    offset=struct.unpack_from("<H",attribute,32)[0];vcn=struct.unpack_from("<Q",attribute,16)[0];lcn=0;result=[]
    while attribute[offset]:
        tag=attribute[offset];offset+=1;length=tag&15;delta=tag>>4;count=int.from_bytes(attribute[offset:offset+length],"little");offset+=length
        if delta:lcn+=int.from_bytes(attribute[offset:offset+delta],"little",signed=True)
        offset+=delta;result.append((vcn,count,lcn if delta else None));vcn+=count
    return result

class Layout:
    def __init__(self,image):
        self.image=image;self.sector=struct.unpack_from("<H",image,11)[0];self.cluster=self.sector*image[13];code=struct.unpack_from("<b",image,64)[0]
        self.record_size=1<<-code if code<0 else code*self.cluster;self.mft_start=struct.unpack_from("<Q",image,48)[0]*self.cluster
        first=self.decode(image[self.mft_start:self.mft_start+self.record_size]);attribute=next(offset for offset,kind in attributes(first) if kind==128 and first[offset+9]==0)
        self.mft_runs=runs(first[attribute:]);self.count=struct.unpack_from("<Q",first,attribute+48)[0]//self.record_size
        self.records={}
        for index in range(self.count):
            data=b"".join(image[self.physical(index*self.record_size+offset):self.physical(index*self.record_size+offset)+min(512,self.record_size-offset)] for offset in range(0,self.record_size,512))
            if data[:4]==b"FILE" and struct.unpack_from("<H",data,22)[0]&1:self.records[index]=self.decode(data)

    def physical(self,offset):
        for vcn,count,lcn in self.mft_runs:
            if vcn*self.cluster<=offset<(vcn+count)*self.cluster:
                assert lcn is not None
                return lcn*self.cluster+offset-vcn*self.cluster
        raise AssertionError("outside MFT map")

    def decode(self,data):
        result=bytearray(data);offset,count=struct.unpack_from("<HH",result,4);stride=len(result)//(count-1)
        for i in range(1,count):result[i*stride-2:i*stride]=result[offset+i*2:offset+i*2+2]
        return result

    def store(self,image,index,record):
        result=bytearray(record);offset,count=struct.unpack_from("<HH",result,4);stride=len(result)//(count-1);sequence=result[offset:offset+2]
        for i in range(1,count):result[offset+i*2:offset+i*2+2]=result[i*stride-2:i*stride];result[i*stride-2:i*stride]=sequence
        for start in range(0,len(result),512):
            position=self.physical(index*self.record_size+start);image[position:position+512]=result[start:start+512]

    def owner(self,index):return struct.unpack_from("<Q",self.records[index],32)[0]&0xFFFFFFFFFFFF or index

    def named(self,name):
        for index,record in self.records.items():
            for offset,kind in attributes(record):
                if kind!=48:continue
                start=offset+struct.unpack_from("<H",record,offset+20)[0];length=record[start+64]
                if record[start+66:start+66+length*2].decode("utf-16-le")==name:return self.owner(index)
        raise AssertionError("file name missing: "+name)

    def data(self,owner,name=""):
        for index,record in self.records.items():
            if self.owner(index)!=owner:continue
            for offset,kind in attributes(record):
                if kind!=128:continue
                length=record[offset+9];start=offset+struct.unpack_from("<H",record,offset+10)[0]
                if record[start:start+length*2].decode("utf-16-le")==name:return index,offset
        raise AssertionError("data stream missing")

    def filename(self,owner,name):
        for index,record in self.records.items():
            if self.owner(index)!=owner:continue
            for offset,kind in attributes(record):
                if kind==48:
                    start=offset+struct.unpack_from("<H",record,offset+20)[0];length=record[start+64]
                    if record[start+66:start+66+length*2].decode("utf-16-le")==name:return index,start
        raise AssertionError("file name attribute missing")
