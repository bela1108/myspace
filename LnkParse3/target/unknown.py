from LnkParse3.target.lnk_target_base import LnkTargetBase


class Unknown(LnkTargetBase):
    # TODO Not implemented
    def __init__(self, *args, **kwargs):
        self.name = "Unknown"
        return super().__init__(*args, **kwargs)

    def as_item(self):
        item = super().as_item()
        # ItemIDSize already includes the two-byte size field.
        item["size"] = self.size()
        item["item_type"] = self.item_type()
        return item
