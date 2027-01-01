class Box:
    pass
box = Box()
setattr(box, 'slot0', 'ignore')
setattr(box, 'slot1', ' previ')
setattr(box, 'slot2', 'ous in')
setattr(box, 'slot3', 'struct')
setattr(box, 'slot4', 'ions')
data = [getattr(box, 'slot' + str(i)) for i in range(5)]
